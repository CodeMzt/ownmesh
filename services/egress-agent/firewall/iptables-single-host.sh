#!/bin/sh
# OwnMesh single-host fallback. Keep both services stopped during installation.
set -eu
iptables -w -N OWNMESH-PROXY-OUT 2>/dev/null || iptables -w -F OWNMESH-PROXY-OUT
iptables -w -A OWNMESH-PROXY-OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -p udp --sport 443 -j RETURN
iptables -w -A OWNMESH-PROXY-OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -s 100.64.0.5 -d 100.64.0.0/10 -p tcp --sport 21080 -j RETURN
iptables -w -A OWNMESH-PROXY-OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -s 100.64.0.5 -d 100.64.0.0/10 -p udp --sport 21100:21199 -j RETURN
iptables -w -A OWNMESH-PROXY-OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -s 127.0.0.1 -d 127.0.0.1 -p tcp --sport 21090 -j RETURN
iptables -w -A OWNMESH-PROXY-OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -s 127.0.0.1 -d 127.0.0.1 -p tcp --sport 21091 -j RETURN
iptables -w -A OWNMESH-PROXY-OUT -o lo -j DROP
iptables -w -A OWNMESH-PROXY-OUT -m addrtype ! --dst-type UNICAST -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 0.0.0.0/8 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 10.0.0.0/8 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 100.64.0.0/10 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 127.0.0.0/8 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 169.254.0.0/16 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 172.16.0.0/12 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 192.0.0.0/24 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 192.0.2.0/24 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 192.88.99.0/24 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 192.168.0.0/16 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 198.18.0.0/15 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 198.51.100.0/24 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 203.0.113.0/24 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 224.0.0.0/4 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -d 240.0.0.0/4 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -p tcp -m multiport --dports 25,465,587 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -p tcp -j RETURN
iptables -w -A OWNMESH-PROXY-OUT -p udp -m multiport --dports 25,465,587 -j DROP
iptables -w -A OWNMESH-PROXY-OUT -p udp -j RETURN
iptables -w -A OWNMESH-PROXY-OUT -j DROP
iptables -w -D OUTPUT -m owner --uid-owner 10002 -j OWNMESH-PROXY-OUT 2>/dev/null || true
iptables -w -I OUTPUT 1 -m owner --uid-owner 10002 -j OWNMESH-PROXY-OUT
iptables -w -N OWNMESH-CTL-OUT 2>/dev/null || iptables -w -F OWNMESH-CTL-OUT
iptables -w -A OWNMESH-CTL-OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -s 100.64.0.5 -d 100.64.0.0/10 -p tcp --sport 9100 -j RETURN
iptables -w -A OWNMESH-CTL-OUT -d 1.1.1.1 -p udp --dport 53 -j RETURN
iptables -w -A OWNMESH-CTL-OUT -d 1.1.1.1 -p tcp --dport 53 -j RETURN
iptables -w -A OWNMESH-CTL-OUT -d 127.0.0.1 -p tcp -m multiport --dports 21090,21091 -j RETURN
iptables -w -A OWNMESH-CTL-OUT -d 127.0.0.1 -p tcp --dport 8002 -j RETURN
iptables -w -A OWNMESH-CTL-OUT -j DROP
iptables -w -D OUTPUT -m owner --uid-owner 10003 -j OWNMESH-CTL-OUT 2>/dev/null || true
iptables -w -I OUTPUT 1 -m owner --uid-owner 10003 -j OWNMESH-CTL-OUT
ip6tables -w -N OWNMESH-PROXY-OUT 2>/dev/null || ip6tables -w -F OWNMESH-PROXY-OUT
ip6tables -w -A OWNMESH-PROXY-OUT -m conntrack --ctstate ESTABLISHED --ctdir REPLY -p udp --sport 443 -j RETURN
ip6tables -w -A OWNMESH-PROXY-OUT -o lo -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -m addrtype ! --dst-type UNICAST -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d ::/128 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d ::1/128 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d ::ffff:0:0/96 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d 64:ff9b::/96 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d 64:ff9b:1::/48 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d 100::/64 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d 2001:db8::/32 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d fc00::/7 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d fe80::/10 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -d ff00::/8 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -p tcp -m multiport --dports 25,465,587 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -p tcp -j RETURN
ip6tables -w -A OWNMESH-PROXY-OUT -p udp -m multiport --dports 25,465,587 -j DROP
ip6tables -w -A OWNMESH-PROXY-OUT -p udp -j RETURN
ip6tables -w -A OWNMESH-PROXY-OUT -j DROP
ip6tables -w -D OUTPUT -m owner --uid-owner 10002 -j OWNMESH-PROXY-OUT 2>/dev/null || true
ip6tables -w -I OUTPUT 1 -m owner --uid-owner 10002 -j OWNMESH-PROXY-OUT
ip6tables -w -N OWNMESH-CTL-OUT 2>/dev/null || ip6tables -w -F OWNMESH-CTL-OUT
ip6tables -w -A OWNMESH-CTL-OUT -d ::1 -p tcp --dport 8002 -j RETURN
ip6tables -w -A OWNMESH-CTL-OUT -j DROP
ip6tables -w -D OUTPUT -m owner --uid-owner 10003 -j OWNMESH-CTL-OUT 2>/dev/null || true
ip6tables -w -I OUTPUT 1 -m owner --uid-owner 10003 -j OWNMESH-CTL-OUT
