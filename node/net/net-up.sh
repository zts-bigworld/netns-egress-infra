#!/bin/sh
# managed-by: workspace-mgr
set -eu
NS=ws02; VETH=veth-ws02; CIDR=10.200.1.0/24; HOSTIP=10.200.1.1; NSIP=10.200.1.2
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns list | awk '{print $1}' | grep -qx "$NS" || ip netns add "$NS"
# 命名空间里那一头直接建在命名空间里，不在主机上先建再挪：每一套的这一头都叫 veth-ns，
# 开机时几套的网络单元同时启动，先建在主机上就会撞名（RTNETLINK answers: File exists），
# 这一套的网络单元失败，工作区、转发、桌面跟着「依赖失败」起不来（2026-11-22 测试机重启后的 ws01）。
if ! ip link show "$VETH" >/dev/null 2>&1; then
    ip link add "$VETH" type veth peer name veth-ns netns "$NS"
fi
ip addr replace "$HOSTIP/24" dev "$VETH"
ip link set "$VETH" up
sysctl -w "net.ipv4.conf.$VETH.rp_filter=2" >/dev/null
# Fail-Closed：命名空间内禁用 IPv6，避免绕过出口规则泄露真实出口。
ip netns exec "$NS" sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 >/dev/null
# 主机侧刻意不做 MASQUERADE。工作区只能经 wsegress 出去；代理异常时整网失败，
# 而不是回落到本机公网 IP 直连——那会泄露真实出口，正是这套架构要避免的状态。
# 直连型站点若确实需要 NAT，应作为站点差异单独处理，不要让所有站点继承。
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr replace "$NSIP/24" dev veth-ns
ip netns exec "$NS" ip link set veth-ns up
ip netns exec "$NS" ip route replace default via "$HOSTIP"
# 代理出口：配置了代理的套，命名空间一建好就装上规则，先于任何工作区进程（重启主机之后命名空间是新建的，也一样）。
# 装不上就让这个网络单元失败，工作区不会在没有出口规则的情况下起来。没有配置代理就什么都不做。
# 装的是 workspace-ctl 为这一套生成的那份；还没生成（升级后的老套）就装模板——模板更严，转发程序哪儿都连不了，
# workspace-ctl 半分钟内会换成生成的那份。
if [ -e /etc/workspace-mgr/egress/ws02.nft ]; then
    ip netns exec "$NS" /usr/sbin/nft -f /etc/workspace-mgr/egress/ws02.nft
elif [ -e /etc/workspace-mgr/egress/ws02.conf ]; then
    ip netns exec "$NS" /usr/sbin/nft -f /usr/local/lib/workspace-mgr/templates/egress.nft
fi
# 和别的防火墙表共存：别的表（例如另一套 Orca 的 orca_isolation）在转发钩子上默认丢弃时，放行我们的网卡，否则工作区出不了网。
# 尽力而为，失败不影响这个网络单元（workspace-ctl 启动工作区时还会再做一次）。见 workspace_ctl/compat.py。
/usr/local/sbin/workspace-ctl fw-compat >/dev/null 2>&1 || true
