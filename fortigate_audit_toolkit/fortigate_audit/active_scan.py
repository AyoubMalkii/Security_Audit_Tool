"""
fortigate_audit.active_scan
==============================

Active network verification for targets extracted by `fortigate_audit.targets`.

*** THIS MODULE MAKES REAL NETWORK CONNECTIONS. ***
Only run it against systems you own or have explicit written authorization
to test. A static configuration file describes intended state; it doesn't
tell you what's actually reachable from the network, what's listening on a
NAT'd or forwarded port, or what certificate/banner a service presents.
This module closes that gap with best-effort, non-destructive checks:

  - TCP connect / UDP probe reachability (single attempt, bounded timeout)
  - TLS version, cipher strength, and certificate inspection (no MITM,
    standard client handshake with verification disabled purely to allow
    inspecting self-signed appliance certs)
  - Banner grabs (SSH identification string, HTTP Server header, FortiOS
    version strings leaked in HTTP responses)
  - A single ICMP ping via the OS ping utility

It does NOT: send exploit payloads, attempt authentication, brute-force
credentials, flood targets, or otherwise deviate from what a single
legitimate client connection would do. Adapted from a standalone active
scanner; behavior is unchanged except that per-probe timeout is now
correctly threaded through from the caller (previously hardcoded).

Zero third-party dependencies -- standard library only (socket, ssl,
subprocess for the ping utility).
"""

from __future__ import annotations

import concurrent.futures
import datetime
import platform
import re
import socket
import ssl
import subprocess
import warnings
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .targets import NetworkTarget

warnings.filterwarnings("ignore")

DEFAULT_TIMEOUT = 5.0  # seconds per probe


@dataclass
class ScanResult:
    ip: str
    port: int
    service: str
    source: str
    protocol: str
    ping_ok: bool = False
    reachable: bool = False
    banner: str = ""
    tls_version: str = ""
    tls_cert_cn: str = ""
    tls_cert_expired: bool = False
    tls_cert_self_signed: bool = False
    tls_weak_cipher: bool = False
    fortios_version: str = ""
    ssh_version: str = ""
    http_server_header: str = ""
    notes: str = ""
    error: str = ""


def _tcp_connect(ip: str, port: int, timeout: float) -> Tuple[bool, str]:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        return True, ""
    except socket.timeout:
        return False, "filtered/timeout"
    except ConnectionRefusedError:
        return False, "closed"
    except OSError as e:
        return False, str(e)


def _udp_probe(ip: str, port: int, payload: bytes, timeout: float) -> Tuple[bool, str]:
    """Best-effort UDP probe -- inherently unreliable (no response != closed), but useful for SNMP/IKE."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(payload, (ip, port))
        data, _ = s.recvfrom(1024)
        s.close()
        return True, data.hex()
    except socket.timeout:
        return False, "no-response"
    except OSError as e:
        return False, str(e)


def _grab_tls(ip: str, port: int, timeout: float) -> dict:
    info = {"tls_version": "", "cert_cn": "", "expired": False, "self_signed": False, "weak_cipher": False, "error": ""}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except AttributeError:
        pass

    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
        wrapped = ctx.wrap_socket(raw, server_hostname=ip)
        info["tls_version"] = wrapped.version() or ""
        cipher = wrapped.cipher()
        if cipher:
            info["weak_cipher"] = any(
                w in cipher[0].upper() for w in ("RC4", "DES", "NULL", "ANON", "EXPORT", "MD5", "SHA1")
            )
        cert = wrapped.getpeercert()
        if cert:
            subject = dict(x[0] for x in cert.get("subject", []))
            issuer = dict(x[0] for x in cert.get("issuer", []))
            info["cert_cn"] = subject.get("commonName", "")
            info["self_signed"] = subject == issuer
            not_after = cert.get("notAfter", "")
            if not_after:
                exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                info["expired"] = exp < datetime.datetime.utcnow()
        wrapped.close()
    except ssl.SSLError as e:
        info["error"] = f"SSL: {e}"
    except Exception as e:
        info["error"] = str(e)
    return info


def _grab_http_banner(ip: str, port: int, timeout: float, tls: bool = True) -> dict:
    info = {"server": "", "fortios_version": "", "status": "", "error": ""}
    request = (
        f"GET / HTTP/1.1\r\nHost: {ip}:{port}\r\n"
        "User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    ).encode()

    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(raw, server_hostname=ip)
        else:
            conn = raw
        conn.sendall(request)
        resp = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            resp += chunk
            if len(resp) > 32768:
                break
        conn.close()
        text = resp.decode("utf-8", errors="replace")
        lines = text.split("\r\n")
        if lines:
            info["status"] = lines[0]
        for line in lines:
            if line.lower().startswith("server:"):
                info["server"] = line.split(":", 1)[1].strip()
        v = re.search(r"FortiOS[/ ]([\d.]+)", text, re.IGNORECASE)
        if v:
            info["fortios_version"] = v.group(1)
        v2 = re.search(r"version[= ](7\.\d+\.\d+)", text, re.IGNORECASE)
        if v2 and not info["fortios_version"]:
            info["fortios_version"] = v2.group(1)
    except Exception as e:
        info["error"] = str(e)
    return info


def _grab_ssh_banner(ip: str, port: int, timeout: float) -> str:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        banner = s.recv(256).decode("utf-8", errors="replace").strip()
        s.close()
        return banner.split("\n")[0]
    except Exception as e:
        return f"error: {e}"


def _grab_tcp_banner(ip: str, port: int, timeout: float) -> str:
    """Generic single-recv banner grab for services with no specific handler (e.g. fabric/fgfm)."""
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            chunk = s.recv(256)
        except socket.timeout:
            chunk = b""
        s.close()
        return chunk.decode("utf-8", errors="replace").strip()[:120]
    except Exception:
        return ""


SNMP_GET_COMMUNITY = (
    b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01"
    b"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x00"
)


def ping_host(ip: str, timeout_s: int = 1) -> bool:
    """Returns True if host responds to a single ICMP ping via the OS ping utility."""
    system = platform.system()
    timeout_s = max(1, int(timeout_s))
    try:
        if system == "Windows":
            cmd = ["ping", "-n", "1", "-w", str(timeout_s * 1000), ip]
        elif system == "Darwin":
            cmd = ["ping", "-c", "1", "-t", str(timeout_s), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(timeout_s), ip]
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s + 2)
        return result.returncode == 0
    except Exception:
        return False


def scan_target(target: NetworkTarget, timeout: float = DEFAULT_TIMEOUT) -> ScanResult:
    """Probe a single NetworkTarget with a single, bounded, non-destructive connection attempt."""
    result = ScanResult(
        ip=target.ip, port=target.port, service=target.service,
        source=target.source, protocol=target.protocol, notes=target.notes,
    )

    result.ping_ok = ping_host(target.ip, timeout_s=max(1, int(timeout / 2)))

    if target.protocol == "udp":
        if target.port == 161:
            payload = SNMP_GET_COMMUNITY
        elif target.port in (500, 4500):
            payload = bytes(32)  # zeroed IKE initiator SPI placeholder -- reachability probe only
        else:
            payload = b""
        ok, resp = _udp_probe(target.ip, target.port, payload, timeout)
        result.reachable = ok
        if ok:
            result.banner = f"UDP response: {resp[:64]}"
        else:
            result.error = resp
        return result

    ok, err = _tcp_connect(target.ip, target.port, timeout)
    result.reachable = ok
    if not ok:
        result.error = err
        return result

    if target.service in ("https-admin", "ssl-vpn"):
        tls = _grab_tls(target.ip, target.port, timeout)
        result.tls_version = tls.get("tls_version", "")
        result.tls_cert_cn = tls.get("cert_cn", "")
        result.tls_cert_expired = tls.get("expired", False)
        result.tls_cert_self_signed = tls.get("self_signed", False)
        result.tls_weak_cipher = tls.get("weak_cipher", False)
        http = _grab_http_banner(target.ip, target.port, timeout, tls=True)
        result.http_server_header = http.get("server", "")
        result.fortios_version = http.get("fortios_version", "")

    elif target.service == "http-admin":
        http = _grab_http_banner(target.ip, target.port, timeout, tls=False)
        result.http_server_header = http.get("server", "")
        result.fortios_version = http.get("fortios_version", "")

    elif target.service == "ssh-admin":
        result.ssh_version = _grab_ssh_banner(target.ip, target.port, timeout)
        vm = re.search(r"FGSSH[_-](\d+)", result.ssh_version)
        if vm:
            result.banner = f"FortiGate SSH build: {vm.group(1)}"

    elif target.service in ("fabric", "capwap"):
        banner = _grab_tcp_banner(target.ip, target.port, timeout)
        if banner:
            result.banner = banner
        result.notes = (result.notes + " -- reachable; relevant to CAPWAP/FGFM CVEs if unpatched").strip()

    elif target.service == "vip-portforward":
        banner = _grab_tcp_banner(target.ip, target.port, timeout)
        if banner:
            result.banner = banner

    return result


def scan_all(
    targets: List[NetworkTarget],
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int = 10,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> List[ScanResult]:
    """
    Parallel scan of all targets. `timeout` is applied to every individual
    probe (previously this was silently ignored and a fixed 5s constant was
    used everywhere regardless of the caller's setting -- fixed here).
    `progress_cb(done, total)` is called after each completed scan.
    """
    results: List[ScanResult] = []
    total = len(targets)
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(scan_target, t, timeout): t for t in targets}
        for fut in concurrent.futures.as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as e:
                t = futures[fut]
                r = ScanResult(ip=t.ip, port=t.port, service=t.service, source=t.source, protocol=t.protocol)
                r.error = str(e)
                results.append(r)
            done += 1
            if progress_cb:
                progress_cb(done, total)
    return results
