"""host-status：只读的整机准备检查。不修改任何东西，也不尝试修复。

每项检查返回 (是否通过, 固定说明文字)。说明文字不包含外部命令的输出。
"""

import re
from types import SimpleNamespace

from . import commpkgs, config, features, hostpkgs, inventory, osinfo, resources, role
from .errors import CtlError

SSHD_TIMEOUT = 15


parse_os_release = osinfo.parse_os_release   # 原来定义在这里，别处还在这么引用


def check_os(files):
    rel = parse_os_release(files.read_text(config.OS_RELEASE))
    version = rel.get("VERSION_ID")
    if rel.get("ID") != config.SUPPORTED_OS_ID or version not in config.SUPPORTED_OS_VERSIONS:
        return False, "系统不是 Ubuntu 22.04 或 24.04"
    if files.machine() != config.SUPPORTED_MACHINE:
        return False, "架构不是 x86_64"
    return True, "Ubuntu %s%s、x86_64" % (version, "（实验性）" if osinfo.is_experimental(version) else "")


def _active_pam_lines(text):
    lines = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def check_pam(files):
    if not any(files.exists(p) for p in config.PAM_MODULE_PATHS):
        return False, "pam_clear_rhost.so 没有安装"
    lines = _active_pam_lines(files.read_text(config.PAM_SSHD))
    clear = next((i for i, l in enumerate(lines) if "pam_clear_rhost.so" in l), None)
    systemd = next((i for i, l in enumerate(lines) if "pam_systemd.so" in l), None)
    if clear is None:
        return False, "/etc/pam.d/sshd 里没有启用 pam_clear_rhost.so"
    if systemd is None:
        return False, "/etc/pam.d/sshd 里没有直接写 pam_systemd.so，无法确认先后"
    if clear > systemd:
        return False, "pam_clear_rhost.so 必须写在 pam_systemd.so 之前"
    return True, "pam_clear_rhost.so 在 pam_systemd.so 之前"


def parse_sshd_t(text):
    """`sshd -T` 每行是「小写键 值」。返回 (键到值列表的映射)。"""
    values = {}
    for line in (text or "").splitlines():
        key, _, val = line.strip().partition(" ")
        if key:
            values.setdefault(key.lower(), []).append(val.strip())
    return values


def check_ssh_quiet(sshd_values):
    if sshd_values is None:
        return False, "无法读取 sshd 的有效配置"
    loglevel = [v.lower() for v in sshd_values.get("loglevel", [])]
    lastlog = [v.lower() for v in sshd_values.get("printlastlog", [])]
    # OpenSSH 里 QUIET 和 SILENT 是同一个级别；`sshd -T` 把配置里的 QUIET 显示成 SILENT（真机 Ubuntu 22.04 实测）。
    if len(loglevel) != 1 or loglevel[0] not in ("quiet", "silent"):
        return False, "sshd 的 LogLevel 不是 QUIET"
    if lastlog != ["no"]:
        return False, "sshd 的 PrintLastLog 不是 no"
    return True, "LogLevel QUIET、PrintLastLog no"


def check_ip_forward(files):
    if (files.read_text(config.SYSCTL_IP_FORWARD) or "").strip() != "1":
        return False, "net.ipv4.ip_forward 不是 1"
    return True, "net.ipv4.ip_forward 为 1"


def check_userns(files):
    """24.04 默认限制普通用户创建用户命名空间；工作区里 Chrome 的沙箱靠它。文件不存在（22.04）算通过。"""
    value = (files.read_text(config.USERNS_RESTRICT) or "").strip()
    if value in ("", "0"):
        return True, "没有限制普通用户创建用户命名空间"
    return False, "AppArmor 限制了普通用户创建用户命名空间，工作区里的 Chrome 沙箱会起不来"


def check_route_localnet(files):
    for path in config.SYSCTL_ROUTE_LOCALNET:
        if (files.read_text(path) or "").strip() != "0":
            return False, "route_localnet 不是 0，工作区可能经路由到达主机的 127.0.0.1"
    return True, "route_localnet 为 0"


def check_dns_file(files):
    text = files.read_text(config.RESOLV_FILE)
    if text is None:
        return False, "工作区专用 DNS 文件不存在"
    servers = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] != "nameserver":
            return False, "工作区专用 DNS 文件里有 nameserver 以外的内容"
        servers.append(parts[1])
    if tuple(servers) != config.DNS_SERVERS:
        return False, "工作区专用 DNS 文件应只有 1.1.1.1 和 8.8.8.8"
    return True, "1.1.1.1、8.8.8.8"


def check_runtime(files):
    if not files.is_executable_file(config.RUNTIME):
        return False, "/usr/bin/orca-ide 不存在或不可执行"
    return True, "/usr/bin/orca-ide 可执行"


def check_firewall(runner):
    res = runner.run([config.BIN["nft"], "list", "table", config.NFT_FAMILY, config.NFT_TABLE])
    if not res.ok:
        return False, "防火墙基线 inet wsiso 不存在"
    missing = [s for s in config.NFT_REQUIRED if s not in res.stdout]
    if missing:
        return False, "防火墙基线 inet wsiso 缺少必要的链或规则"
    return True, "inet wsiso 的 input、forward 链和规则都在"


MAX_RUNNING_RE = re.compile(r"^\s*MAX_RUNNING\s*=\s*(\d{1,2})\s*$", re.ASCII | re.MULTILINE)
RUNNING_UNIT_RE = re.compile(r"ws0[1-8]\.service", re.ASCII)


def read_max_running(files):
    m = MAX_RUNNING_RE.search(files.read_text(config.LIMITS_FILE) or "")
    return int(m.group(1)) if m else None


MAX_SHARED_LINE_RE = re.compile(r"^[ \t]*MAX_SHARED[ \t]*=", re.ASCII | re.MULTILINE)
MAX_SHARED_RE = re.compile(r"^[ \t]*MAX_SHARED[ \t]*=[ \t]*(\d{1,2})[ \t]*$", re.ASCII | re.MULTILINE)


def read_max_shared(files):
    """通讯区（共享型）同时运行的上限，单独计数，不占 MAX_RUNNING（设计 23 第 12.2 节）。
    limits.conf 没写这一项（升级前装的服务器都是这样）就是 config.DEFAULT_MAX_SHARED；
    写了但不合法（不是 0 到 MAX_SHARED_LIMIT 的整数）返回 None，调用方必须当作配置错误。"""
    text = files.read_text(config.LIMITS_FILE) or ""
    if not MAX_SHARED_LINE_RE.search(text):
        return config.DEFAULT_MAX_SHARED
    m = MAX_SHARED_RE.search(text)
    if not m or int(m.group(1)) > config.MAX_SHARED_LIMIT:
        return None
    return int(m.group(1))


RESERVED_PORTS_RE = re.compile(r"^[ \t]*RESERVED_PORTS[ \t]*=([^\n]*)$", re.ASCII | re.MULTILINE)


def read_reserved_ports(files):
    """limits.conf 里的 RESERVED_PORTS=6770,6772：分配时要避开的端口（管理员电脑上被别的程序占了的本机端口）。

    没有这一项返回空集合。写法不合法（不是整数、不在 6768 到 6775 之间）返回 None，
    调用方必须当作配置错误，不能当作「没有保留端口」。
    """
    text = files.read_text(config.LIMITS_FILE) or ""
    found = RESERVED_PORTS_RE.findall(text)
    ports = set()
    for value in found:
        value = value.strip()
        if not value:
            continue
        for token in value.split(","):
            token = token.strip()
            if not re.fullmatch(r"\d{4}", token, re.ASCII):
                return None
            port = int(token)
            if not (config.PORT_MIN <= port <= config.PORT_MAX):
                return None
            ports.add(port)
    return ports


def running_ids(runner):
    """正在运行的套的编号（看 wsNN.service 是不是 running）。"""
    res = runner.run([
        config.BIN["systemctl"], "list-units", "--type=service", "--state=running",
        "--no-legend", "--plain", "--no-pager",
    ])
    names = {line.split()[0] for line in res.stdout.splitlines() if line.split()}
    return sorted(n[:-len(".service")] for n in names if RUNNING_UNIT_RE.fullmatch(n))


def count_running(runner):
    return len(running_ids(runner))


def running_by_role(runner, records):
    """正在运行的套按类型分开数：{"work": 工作区, "comm": 通讯区}。记录里没有的、没有 role 的都算工作区（宁可多算名额）。"""
    ids = running_ids(runner)
    comm = sum(1 for ws_id in ids if role.is_comm((records or {}).get(ws_id)))
    return {"work": len(ids) - comm, "comm": comm}


def mem_available_mb(files):
    for line in (files.read_text(config.MEMINFO) or "").splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) // 1024
    return None


def run(runner, files, store=None):
    sshd = runner.run([config.BIN["sshd"], "-T"], timeout=SSHD_TIMEOUT)
    sshd_values = parse_sshd_t(sshd.stdout) if sshd.ok else None

    checks = {}
    for name, (ok, detail) in (
        ("os", check_os(files)),
        ("pam", check_pam(files)),
        ("sshQuiet", check_ssh_quiet(sshd_values)),
        ("ipForward", check_ip_forward(files)),
        ("routeLocalnet", check_route_localnet(files)),
        ("userns", check_userns(files)),
        ("dnsFile", check_dns_file(files)),
        ("runtime", check_runtime(files)),
        ("firewall", check_firewall(runner)),
    ):
        checks[name] = {"ok": ok, "detail": detail}

    missing = [name for name, c in checks.items() if not c["ok"]]
    ssh_ports = []
    if sshd_values:
        ssh_ports = sorted({int(p) for p in sshd_values.get("port", []) if p.isdigit()})

    try:
        records = store.records() if store is not None else {}
    except CtlError:  # 读不了记录时按「全是工作区」数，不让整机状态因此失败（和 resources.capacity 一样）
        records = {}
    counts = running_by_role(runner, records)

    return {
        "prepared": not missing,
        "checks": checks,
        "missing": missing,
        "diskQuota": "未限制",
        # 只读信息，不算「整机准备」的一项：缺软件包不拦创建，第一次 provision 会自动装。
        "desktopPackages": hostpkgs.status(SimpleNamespace(runner=runner, files=files)),
        # 通讯区用的软件（设计 24）：也只是信息，缺了不拦创建，第一次创建通讯区时自动下载
        "commPackages": commpkgs.status(SimpleNamespace(runner=runner, files=files)),
        "capacity": {
            "memAvailableMB": mem_available_mb(files),
            # running 只数工作区（通讯区不占 MAX_RUNNING 名额）；通讯区单独是 sharedRunning / maxShared
            "running": counts["work"],
            "maxRunning": read_max_running(files),
            "sharedRunning": counts["comm"],
            "maxShared": read_max_shared(files),
            "reservedPorts": sorted(read_reserved_ports(files) or []),
            **resources.capacity(files, store),
        },
        "sshPorts": ssh_ports,
        "occupied": inventory.collect(runner, files),
        # 装机时选的功能（设计 28）：能不能建通讯区，通讯区里开不开私聊、群聊。页面和安装面板据此显示
        "features": dict(features.read(files), compute=features.read_compute(files)),
    }
