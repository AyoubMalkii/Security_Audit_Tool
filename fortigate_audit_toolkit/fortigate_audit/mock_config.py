"""
fortigate_audit.mock_config
=============================

A single, reusable mock FortiGate configuration containing at least one
deliberate violation for every rule implemented by the engine. Used by the
CLI demo (`python -m fortigate_audit.cli`) and offered as a one-click sample
in the Streamlit dashboard.
"""

MOCK_FORTIGATE_CONFIG = r"""#config-version=FGT60F-7.2.6-FW-build1577-230608:opmode=0:vdom=1:user=admin
config system global
    set hostname "FGT-EDGE-01"
    set admin-http-enable enable
    set admin-https-redirect disable
    set admin-ssh-port 44322
    set timezone 04
end

config system interface
    edit "port1"
        set vdom "root"
        set ip 203.0.113.10 255.255.255.0
        set allowaccess ping https ssh http fgfm
        set alias "wan1"
        set role wan
    next
    edit "port2"
        set vdom "root"
        set ip 10.10.10.1 255.255.255.0
        set allowaccess ping https ssh
        set alias "lan"
        set role lan
    next
    edit "port3"
        set vdom "root"
        set ip 172.16.0.1 255.255.255.0
        set allowaccess ping telnet
        set alias "internet-backup"
        set role wan
    next
    edit "port4"
        set vdom "root"
        set ip 10.20.0.1 255.255.255.0
        set allowaccess ping https ssh snmp
        set alias "dmz"
        set role dmz
    next
    edit "port5"
        set vdom "root"
        set ip 10.30.0.1 255.255.255.0
        set allowaccess ping https ssh
        set alias "guestvlan"
        set role lan
    next
end

config system zone
    edit "internal"
        set interface "port2"
    next
    edit "dmz"
        set interface "port4"
    next
    edit "guestvlan"
        set interface "port5"
    next
end

config system admin
    edit "admin"
        set accprofile "super_admin"
        set vdom "root"
        set two-factor disable
    next
    edit "admin_ops"
        set accprofile "super_admin"
        set vdom "root"
        set two-factor disable
    next
    edit "admin_net"
        set accprofile "super_admin"
        set vdom "root"
        set two-factor disable
        set trusthost1 10.10.10.0 255.255.255.0
    next
    edit "admin_audit"
        set accprofile "prof_admin"
        set vdom "root"
        set two-factor disable
    next
end

config firewall local-in-policy
    edit 1
        set intf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "SSH"
        set schedule "always"
    next
end

config vpn ssl settings
    set servertype "webserver"
    set ssl-min-proto-ver tls1-1
    set port 443
end

config vpn ipsec phase1-interface
    edit "branch-office-tunnel"
        set interface "port1"
        set proposal 3des-md5 aes256-sha256
        set dhgrp 14
    next
end

config firewall ssl-ssh-profile
    edit "certificate-inspection"
        config https
            set ports 443
            set status certificate-inspection
        end
    next
end

config firewall policy
    edit 1
        set name "internal-to-external"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "10.10.10.0/24"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set ssl-ssh-profile "certificate-inspection"
    next
    edit 2
        set name "any-any-permit"
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 3
        set name "deny-legacy"
        set srcintf "port3"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set schedule "always"
        set service "ALL"
    next
    edit 4
        set name "guestvlan-to-internet"
        set srcintf "port5"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end

config firewall DoS-policy
    edit 1
        set interface "port1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set log enable
                set action pass
            next
            edit "udp_flood"
                set status disable
                set log disable
                set action block
            next
        end
    next
end

config firewall shaping-policy
    edit 1
        set name "lan-default"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set status disable
    next
    edit 2
        set name "internal-to-external-noop"
        set srcintf "port4"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set status enable
    next
end
"""
