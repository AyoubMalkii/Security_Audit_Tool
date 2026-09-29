"""
fortigate_audit.ollama_client
================================

Minimal client for a locally-running Ollama server (https://ollama.com),
used by the optional AI Assistant tab in app.py to generate natural-language
executive summaries and answer questions about audit findings.

Standard library only (urllib) -- no extra pip dependency is required
beyond having Ollama itself installed and running locally. Everything is
local-only: findings never leave the machine running Ollama unless you
point `host` at a remote instance yourself.

Ollama must be running separately (`ollama serve`, usually started
automatically by the desktop app) with at least one model pulled
(`ollama pull llama3.1`) before this module can do anything useful.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, Generator, List

DEFAULT_HOST = "http://localhost:11434"
DEFAULT_MODEL = "llama3.2:3b"


@dataclass
class OllamaResponse:
    text: str
    model: str
    done: bool
    error: str = ""


def is_reachable(host: str = DEFAULT_HOST, timeout: float = 3.0) -> bool:
    """Quick liveness check -- True if something answers at `host`."""
    try:
        urllib.request.urlopen(f"{host.rstrip('/')}/api/tags", timeout=timeout)
        return True
    except Exception:
        return False


def list_models(host: str = DEFAULT_HOST, timeout: float = 5.0) -> List[str]:
    """Return model names currently pulled in the local Ollama instance, or [] if unreachable."""
    try:
        req = urllib.request.Request(f"{host.rstrip('/')}/api/tags")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return [m["name"] for m in data.get("models", [])]
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, json.JSONDecodeError, KeyError):
        return []


def chat(
    messages: List[Dict[str, str]],
    model: str = DEFAULT_MODEL,
    host: str = DEFAULT_HOST,
    timeout: float = 120.0,
    temperature: float = 0.2,
) -> OllamaResponse:
    """
    Single-shot (non-streaming) chat completion against a local Ollama server.

    `messages` follows the standard role/content list:
        [{"role": "system", "content": "..."}, {"role": "user", "content": "..."}]

    Ollama is stateless between calls -- the full message history must be
    resent every time, same as any other chat-completion API.
    """
    payload = {"model": model, "messages": messages, "stream": False, "options": {"temperature": temperature}}
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{host.rstrip('/')}/api/chat", data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return OllamaResponse(text=data.get("message", {}).get("content", ""), model=model, done=True)
    except urllib.error.URLError as e:
        return OllamaResponse(
            text="", model=model, done=False,
            error=f"Cannot reach Ollama at {host} ({e}). Is 'ollama serve' running?",
        )
    except (TimeoutError, ValueError, json.JSONDecodeError) as e:
        return OllamaResponse(text="", model=model, done=False, error=str(e))


def chat_stream(
    messages: List[Dict[str, str]],
    model: str = DEFAULT_MODEL,
    host: str = DEFAULT_HOST,
    timeout: float = 120.0,
    temperature: float = 0.2,
) -> Generator[str, None, None]:
    """Streaming variant of chat() -- yields text chunks as they arrive."""
    payload = {"model": model, "messages": messages, "stream": True, "options": {"temperature": temperature}}
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{host.rstrip('/')}/api/chat", data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for line in resp:
                line = line.strip()
                if not line:
                    continue
                try:
                    chunk = json.loads(line.decode("utf-8"))
                except json.JSONDecodeError:
                    continue
                content = chunk.get("message", {}).get("content", "")
                if content:
                    yield content
                if chunk.get("done"):
                    break
    except (urllib.error.URLError, TimeoutError) as e:
        yield f"\n\n[connection error: {e}]"


def build_findings_context(
    findings: List[Dict[str, str]],
    cves: List[Dict[str, object]],
    device: Dict[str, str],
    max_findings_per_severity: int = 15,
    max_cves: int = 15,
) -> str:
    """
    Condense audit findings + CVE matches into a compact text block suitable
    for a local model's (often small) context window. Caps items per
    severity rather than truncating blindly, so the model always sees the
    full CRITICAL/HIGH picture even on a large config.
    """
    lines = [
        f"Device: {device.get('hostname', 'unknown')} running FortiOS "
        f"{device.get('fortios_version', 'unknown')}",
        f"\nTotal static findings: {len(findings)}",
    ]

    by_severity: Dict[str, List[Dict[str, str]]] = {}
    for f in findings:
        by_severity.setdefault(f["severity"], []).append(f)

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        items = by_severity.get(sev, [])
        if not items:
            continue
        lines.append(f"\n{sev} ({len(items)}):")
        for f in items[:max_findings_per_severity]:
            lines.append(f"- [{f['category']}] {f['target_component']}: {f['issue_description']}")
        if len(items) > max_findings_per_severity:
            lines.append(f"  ... and {len(items) - max_findings_per_severity} more {sev} findings")

    if cves:
        lines.append(f"\nCVE matches ({len(cves)}):")
        for c in cves[:max_cves]:
            kev = " [KEV/actively exploited]" if c.get("kev") else ""
            lines.append(f"- {c['cve_id']} ({c['severity']}, CVSS {c['cvss']}){kev}: {c['title']}")

    return "\n".join(lines)


SYSTEM_PROMPT = (
    "You are a FortiGate security analyst assistant. You will be given the "
    "findings from an offline static configuration audit and, optionally, "
    "CVE matches for the device's FortiOS version. Answer questions using "
    "only that data -- never invent a finding, CVE, or CLI command that "
    "wasn't provided to you. When asked for remediation, prefer the exact "
    "CLI syntax already present in the findings. Be direct and concise."
)