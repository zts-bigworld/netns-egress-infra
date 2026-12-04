"""收集主机上已被占用的资源：命名空间、10.200.x 网段、端口、wsNN 用户。

只看监听不够：手工环境停止时它的端口没人监听，所以还要扫描非本系统的单元文件和脚本里声明的端口和网段。
"""

import os
import re

from . import config

NETNS_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
ADDR_RE = re.compile(r"\binet (\d+\.\d+\.\d+\.\d+)/(\d+)", re.ASCII)
LINK_NAME_RE = re.compile(r"^\d+:\s+([^:\s@]+)", re.ASCII)
WILDCARD_ADDRS = frozenset(("0.0.0.0", "*", "[::]", "::", ""))
SUBNET_RE = re.compile(r"\b10\.200\.(\d{1,3})\.\d{1,3}\b", re.ASCII)
DECLARED_PORT_RES = (
    re.compile(r"--port[= ]+(\d{2,5})\b", re.ASCII),
    re.compile(r"""\b127\.0\.0\.1["']?\s*[:,]\s*(\d{2,5})\b""", re.ASCII),
    re.compile(r"""\b10\.200\.\d{1,3}\.\d{1,3}["']?\s*[:,]\s*(\d{2,5})\b""", re.ASCII),
)

# 只关心本机端口组里工作区端口和管理端口这一段，其他端口与分配无关，也不往外报。
# 端口组运行时才确定（config.use_port_group），所以每次现取，不能在导入时存下来。
def _in_range(port):
    return config.PORT_MIN <= port <= config.MGMT_PORT


def parse_netns_list(text):
    names = []
    for line in (text or "").splitlines():
        token = line.split(" ", 1)[0].strip()
        if token and NETNS_NAME_RE.fullmatch(token):
            names.append(token)
    return sorted(set(names))


def parse_subnets(text):
    """从 `ip -4 -o addr` 或 `ip -4 route` 的输出里取 10.200.N.x 的 N。"""
    found = set()
    for m in SUBNET_RE.finditer(text or ""):
        n = int(m.group(1))
        if 0 <= n <= 255:
            found.add(n)
    return found


def parse_host_addrs(text):
    """`ip -4 -o addr` 输出里的本机 IPv4 地址。"""
    return sorted({m.group(1) for m in ADDR_RE.finditer(text or "")})


def parse_listeners(text):
    """`ss -Hltn` 的第 4 列是本地地址。返回 (地址, 端口, 原始行)。"""
    rows = []
    for line in (text or "").splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local = cols[3]
        addr, sep, port = local.rpartition(":")
        if sep and port.isdigit():
            rows.append((addr, int(port), line))
    return rows


def parse_listen_ports(text):
    """`ss -Hltn` 的第 4 列是本地地址，端口在最后一个冒号后面。"""
    return {port for _, port, _ in parse_listeners(text)}


def parse_link_names(text):
    """`ip -o link` 里的网卡名，去掉 `@ifN` 和后面的标志。"""
    names = set()
    for line in (text or "").splitlines():
        match = LINK_NAME_RE.match(line.strip())
        if match:
            names.add(match.group(1))
    return names


def is_wildcard_addr(addr):
    return addr in WILDCARD_ADDRS


def _is_managed(text):
    head = (text or "").splitlines()[:5]
    return any(line.strip() == config.MANAGED_MARKER for line in head)


def scan_declared(files):
    """扫描非本系统的单元文件和脚本，返回 (端口集合, 网段 N 集合, 来源文件列表)。"""
    ports, subnets, sources = set(), set(), []
    candidates = []
    for name in files.listdir(config.SYSTEMD_DIR):
        if name.endswith(".service"):
            candidates.append(os.path.join(config.SYSTEMD_DIR, name))
    for d in config.SCRIPT_DIRS:
        for name in files.listdir(d):
            candidates.append(os.path.join(d, name))

    for path in candidates:
        if not files.is_regular_file(path):
            continue
        text = files.read_text(path)
        if not text or _is_managed(text):
            continue
        hit = False
        for rx in DECLARED_PORT_RES:
            for m in rx.finditer(text):
                p = int(m.group(1))
                if _in_range(p):
                    ports.add(p)
                    hit = True
        s = parse_subnets(text)
        if s:
            subnets |= s
            hit = True
        if hit:
            sources.append(path)
    return ports, subnets, sources


def parse_ws_users(passwd_text):
    users = []
    for line in (passwd_text or "").splitlines():
        name = line.split(":", 1)[0]
        if name in config.IDS:
            users.append(name)
    return sorted(users)


def collect(runner, files):
    ip, ss = config.BIN["ip"], config.BIN["ss"]

    netns = parse_netns_list(runner.run([ip, "netns", "list"]).stdout)
    addr_out = runner.run([ip, "-4", "-o", "addr"]).stdout
    route_out = runner.run([ip, "-4", "route"]).stdout
    subnets = parse_subnets(addr_out) | parse_subnets(route_out)

    host_ports = {p for p in parse_listen_ports(runner.run([ss, "-Hltn"]).stdout) if _in_range(p)}
    ns_ports = {}
    for name in netns:
        out = runner.run([ip, "netns", "exec", name, ss, "-Hltn"]).stdout
        ports = sorted(p for p in parse_listen_ports(out) if _in_range(p))
        if ports:
            ns_ports[name] = ports

    declared_ports, declared_subnets, sources = scan_declared(files)

    return {
        "netns": netns,
        "subnets": sorted(subnets),
        "declaredSubnets": sorted(declared_subnets),
        "hostPorts": sorted(host_ports),
        "nsPorts": ns_ports,
        "declaredPorts": sorted(declared_ports),
        "declaredBy": sources,
        "users": parse_ws_users(files.read_text(config.PASSWD_FILE)),
    }
