#!/bin/sh
set -eu

bridge=securi-br0
chain=SECURI-EGRESS
iptables -w -S DOCKER-USER >/dev/null
iptables -w -N "$chain" 2>/dev/null || iptables -w -S "$chain" >/dev/null

for prefix in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 \
  172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 \
  198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3; do
  iptables -w -C "$chain" -d "$prefix" -j REJECT 2>/dev/null ||
    iptables -w -A "$chain" -d "$prefix" -j REJECT
done

iptables -w -C DOCKER-USER -i "$bridge" -m conntrack --ctstate NEW -j "$chain" 2>/dev/null ||
  iptables -w -I DOCKER-USER 1 -i "$bridge" -m conntrack --ctstate NEW -j "$chain"
iptables -w -C INPUT -i "$bridge" -m conntrack --ctstate NEW -j REJECT 2>/dev/null ||
  iptables -w -I INPUT 1 -i "$bridge" -m conntrack --ctstate NEW -j REJECT
