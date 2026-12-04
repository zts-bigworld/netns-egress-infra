#!/bin/sh
# managed-by: workspace-mgr
NS=wsNN; VETH=veth-wsNN; CIDR=10.200.N.0/24
iptables -t nat -D POSTROUTING -s "$CIDR" ! -o "$VETH" -j MASQUERADE 2>/dev/null || true
ip link del "$VETH" 2>/dev/null || true
ip netns del "$NS" 2>/dev/null || true
exit 0
