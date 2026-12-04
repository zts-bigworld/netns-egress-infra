"""start、stop、status、link。

start 按固定的 7 步走，某一步失败就停，状态写成 failed，不拆除已经做的部分。
stop 只停转发和工作区服务，并 disable 这两个单元（D-01）。命名空间保留。
link 的正则只按设计写明的形状匹配；路径细节等真机日志确认（D-03）。
"""

import ipaddress
import re

from . import compat, config, egress, errors, features, files, hoststatus, identity, inventory, orcalink, rdp, render, resources, role
from . import pairing as pairing_check
from .errors import CtlError
from .runner import UnmanagedFile
from .state import derive, locked_work, derive_for


class LinkText:
    """link 成功时标准输出就是这一两行，不包进 JSON，也不进日志。

    text 是浏览器用的 http 链接（Web client URL）；pairing 是 Windows 上 Orca 客户端用的
    orca://pair 配对链接（Pairing URL），日志里没有时是 None。
    """

    def __init__(self, text, pairing=None):
        self.text = text
        self.pairing = pairing


_PAIRING = re.compile(r"orca://pair\?[^\s\"'<>]+")


def _fail(step):
    raise CtlError(errors.STEP_FAILED, step, "这一步失败")


def _has_desktop(rec):
    """这一套装过桌面环境（setup 成功过）。没装过的套（老的，或 setup 还没做完）启动时不碰桌面单元。"""
    return type(rec.get("setupVersion")) is int and rec["setupVersion"] >= 1


def component_on(rec, name):
    """管理员有没有关掉这个组件（设计 19）。老记录没有 components，就是全开。"""
    return bool((rec.get("components") or {}).get(name, True))


def components_view(rec):
    """status 里报告的开关。微信桥只有通讯区有（设计 24）：工作区不报这一项，页面据此决定显示不显示这一行。"""
    names = ("desktop", "rdp", "files") + (("wxbridge",) if role.is_comm(rec) else ())
    return {name: component_on(rec, name) for name in names}


def _run(runner, argv, step, timeout=30, ok=(0,)):
    res = runner.run(argv, timeout=timeout)
    if res.returncode not in ok:
        _fail(step)
    return res


def systemctl_show(runner, unit):
    res = runner.run([
        config.BIN["systemctl"], "show", unit,
        "-p", "ActiveState", "-p", "SubState", "-p", "MainPID", "-p", "LoadState",
        "--no-pager",
    ], timeout=15)
    info = {}
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            key, sep, val = line.partition("=")
            if sep:
                info[key.strip()] = val.strip()
    return info


def _is_simple_running(info):
    return info.get("ActiveState") == "active" and info.get("SubState") == "running"


def _is_net_up(info):
    return info.get("ActiveState") == "active" and info.get("SubState") == "exited"


# 出网检查：在这一套的命名空间里用 python3 连几个公网地址的 443 端口，连上、或者对方明确拒绝（有回应）都算通。
# 不用 ping：Ubuntu 22.04 的精简镜像默认没有 iputils-ping，命令不存在时每次都「失败」，会误报「网络」一步失败
# （真机上 ws01 就是这样，网络其实是通的）。TCP 检查只依赖已经在用的 python3，也不受 ICMP 被过滤的影响。
_REACHABLE = (
    "import errno,socket,sys\n"
    "for spec in sys.argv[1:]:\n"
    " h,p=spec.rsplit(':',1)\n"
    " s=socket.socket()\n"
    " s.settimeout(3)\n"
    " try:\n"
    "  rc=s.connect_ex((h,int(p)))\n"
    " except OSError:\n"
    "  rc=-1\n"
    " finally:\n"
    "  s.close()\n"
    " if rc in (0,errno.ECONNREFUSED):\n"
    "  raise SystemExit(0)\n"
    "raise SystemExit(1)\n"
)
NET_PROBE_TARGETS = ("1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443")

# 刚建好的网络不一定马上能出网：第一次真机创建时「网络」一步失败，几分钟后同样的检查又通了（F-M8-1）。
# 所以不是只检查一次，而是在这个时间内重试，任何一个地址通就算通过。
NET_PROBE_SECONDS = 25
NET_PROBE_PAUSE = 3


def _net_reachable(ctx, netns):
    deadline = ctx.monotonic() + NET_PROBE_SECONDS
    while True:
        res = ctx.runner.run(
            [config.BIN["ip"], "netns", "exec", netns, config.BIN["python3"], "-I", "-c", _REACHABLE]
            + list(NET_PROBE_TARGETS),
            timeout=30,
        )
        if res.returncode == 0:
            return True
        if ctx.monotonic() >= deadline:
            return False
        ctx.sleep(NET_PROBE_PAUSE)


def _wait_running(ctx, unit, timeout):
    deadline = ctx.monotonic() + timeout
    while True:
        info = systemctl_show(ctx.runner, unit)
        if _is_simple_running(info):
            return info
        if ctx.monotonic() >= deadline:
            return None
        ctx.sleep(1)


def _host_addrs(ctx):
    res = ctx.runner.run([config.BIN["ip"], "-4", "-o", "addr"], timeout=15)
    if res.returncode != 0:
        _fail("网络隔离")
    addrs = []
    for addr in inventory.parse_host_addrs(res.stdout):
        try:
            ipaddress.IPv4Address(addr)
        except ValueError:
            continue
        addrs.append(addr)
    return addrs


def _ssh_ports(ctx):
    res = ctx.runner.run([config.BIN["sshd"], "-T"], timeout=15)
    if res.returncode != 0:
        _fail("网络隔离")
    values = hoststatus.parse_sshd_t(res.stdout)
    ports = []
    for text in values.get("port", []):
        if text.isdigit() and 1 <= int(text) <= 65535:
            ports.append(int(text))
    return sorted(set(ports))


def _channel_allowed(ctx, ws_id):
    """这一套是通讯区、开通了 Orca 通道或文件互传通道时，规则故意放行的「目标地址:端口」（设计 25、26）。
    规则在通讯区 stop 时留着（由记录决定），所以再次 start 时自检一定连得上它们，不能算隔离失败。
    只排除这一两个精确的地址端口：目标的其他端口（RDP、VNC 等）和别的套照常要连不上。"""
    return {"%s:%d" % pair for pair in egress.channels(ctx, ws_id)}


def _isolation_targets(ctx, ws_id):
    addrs = _host_addrs(ctx)
    ports = _ssh_ports(ctx)
    if not addrs or not ports:
        _fail("网络隔离")
    targets = []
    for addr in addrs:
        for port in ports:
            targets.append("%s:%d" % (addr, port))
        targets.append("%s:%d" % (addr, config.MGMT_PORT))
    allowed = _channel_allowed(ctx, ws_id)
    for other_id, other in ctx.store.records().items():
        if other_id == ws_id:
            continue
        other_unit = derive(other_id)["units"][1]
        if _is_simple_running(systemctl_show(ctx.runner, other_unit)):
            ns_ip = derive(other_id)["nsIp"]
            other_ports = [other["port"]]
            if _has_desktop(other):
                other_ports += [config.RDP_NS_PORT, config.VNC_NS_PORT]
            other_ports.append(config.FILES_NS_PORT)
            for port in other_ports:
                spec = "%s:%d" % (ns_ip, port)
                if spec not in allowed:
                    targets.append(spec)
    return targets


# 连接成功（connect_ex 为 0）才把退出码置 1。超时和拒绝都算隔离成立。
_ISOLATION = (
    "import socket,sys\n"
    "rc=0\n"
    "for spec in sys.argv[1:]:\n"
    " h,p=spec.rsplit(':',1)\n"
    " s=socket.socket()\n"
    " s.settimeout(3)\n"
    " try:\n"
    "  rc|=(1 if s.connect_ex((h,int(p)))==0 else 0)\n"
    " except OSError:\n"
    "  pass\n"
    " finally:\n"
    "  s.close()\n"
    "raise SystemExit(rc)\n"
)


def _isolate(ctx, ws_id, netns):
    targets = _isolation_targets(ctx, ws_id)
    argv = [
        config.BIN["ip"], "netns", "exec", netns,
        config.BIN["python3"], "-I", "-c", _ISOLATION,
    ]
    argv.extend(targets)
    timeout = min(180, 5 + 4 * len(targets))
    res = ctx.runner.run(argv, timeout=timeout)
    if res.returncode != 0:
        _fail("网络隔离")


def _listeners(ctx, port, step, netns=None):
    ss = config.BIN["ss"]
    if netns:
        argv = [config.BIN["ip"], "netns", "exec", netns, ss, "-Hltn"]
    else:
        argv = [ss, "-Hltn"]
    res = ctx.runner.run(argv, timeout=15)
    if res.returncode != 0:
        _fail(step)
    return [row for row in inventory.parse_listeners(res.stdout) if row[1] == port]


# orca-ide 启动后要先做数据库、自检、终端守护进程，之后才开始监听（真机日志里是 "Orca server ready"
# 之后才有端口），所以命名空间内的监听要等，不能只查一次。
# 真机（2 核 3 GB，刚装完环境、缓存是冷的）上从单元启动到监听用过 45 秒，所以 orca-ide 等 90 秒；
# start 的接口超时是 300 秒，set-port 是 180 秒（运行中换端口还要先等服务起来），90 秒放得下。
# 桌面的 RDP 端口（命名空间内的 999，xrdp）不经过数据库和自检，仍然等 30 秒。
_PORT_WAIT_SECONDS = 90
_DESKTOP_PORT_WAIT_SECONDS = 30


def _check_port(ctx, info, port, step="端口", host_port=None, wait=_PORT_WAIT_SECONDS):
    """命名空间内要在 port 上监听；主机上（host_port，默认同一个）不能是通配地址。"""
    host_port = port if host_port is None else host_port
    deadline = ctx.monotonic() + wait
    while True:
        host_rows = _listeners(ctx, host_port, step)
        # 主机上被占成通配地址是确定的错误（命名空间没生效，或别的进程占了），不用等。
        if any(inventory.is_wildcard_addr(addr) for addr, _port, _line in host_rows):
            _fail(step)
        if _listeners(ctx, port, step, netns=info["netns"]):
            return
        if ctx.monotonic() >= deadline:
            _fail(step)
        ctx.sleep(1)


def _proxy_ok(info, rows, any_pid=False):
    """转发只能在 127.0.0.1，并且是这个单元自己的进程。any_pid：websockify 会为每个连接 fork，
    监听套接字可能同时出现在父子进程里，所以只要求主进程在其中；其他转发程序（workspace-proxy）必须正好是主进程。"""
    if len(rows) != 1 or rows[0][0] != "127.0.0.1":
        return False
    pids = re.findall(r"pid=(\d+)", rows[0][2])
    main = info.get("MainPID", "")
    if not (main.isdigit() and int(main) > 1):
        return False
    return main in pids if any_pid else (len(pids) == 1 and pids[0] == main)


def _check_proxy(ctx, unit, port, step="转发", any_pid=False):
    deadline = ctx.monotonic() + 5
    while True:
        info = systemctl_show(ctx.runner, unit)
        res = ctx.runner.run([config.BIN["ss"], "-Hltnp"], timeout=15)
        if res.returncode != 0:
            _fail(step)
        rows = [row for row in inventory.parse_listeners(res.stdout) if row[1] == port]
        if _proxy_ok(info, rows, any_pid):
            return
        if ctx.monotonic() >= deadline:
            break
        ctx.sleep(1)
    _fail(step)


def _check_environ(ctx, info):
    pid_text = info.get("MainPID", "")
    if not pid_text.isdigit() or int(pid_text) <= 1:
        _fail("环境变量")
    blob = ctx.files.read_text("/proc/%d/environ" % int(pid_text))
    if blob is None:
        _fail("环境变量")
    for item in blob.split("\0"):
        if item.split("=", 1)[0].startswith("SSH_"):
            raise CtlError(errors.STEP_FAILED, "环境变量", "进程环境里有 SSH 变量")


def start_service_and_proxy(ctx, ws_id, port):
    """start 的步骤 3 至 6：工作区服务、环境变量、端口、转发。不启动网络，也不 enable。"""
    info = derive_for(ctx, ws_id)
    svc_unit = info["units"][1]
    proxy_unit = info["units"][2]
    _run(ctx.runner, [config.BIN["systemctl"], "start", svc_unit], "工作区服务", timeout=60)
    running = _wait_running(ctx, svc_unit, 30)
    if running is None:
        _fail("工作区服务")
    ctx.sleep(3)
    running = systemctl_show(ctx.runner, svc_unit)
    if not _is_simple_running(running):
        _fail("工作区服务")
    _check_environ(ctx, running)
    _check_port(ctx, info, port)
    _run(ctx.runner, [config.BIN["systemctl"], "start", proxy_unit], "转发", timeout=30)
    _check_proxy(ctx, proxy_unit, port)


def ensure_network(ctx, ws_id):
    """起这一套的网络并做隔离自检。start 和 setup 都先做这一步：
    工作区的任何代码（orca-ide、桌面、npm 安装脚本）都必须在隔离自检通过之后才运行。"""
    info = derive_for(ctx, ws_id)
    net_unit = info["units"][0]
    # 老套的网络脚本先换成现在的模板（修过开机时几套同时起网络会撞名的问题，见 render.refresh_net_scripts）
    try:
        render.refresh_net_scripts(ctx, ws_id, ctx.store.get(ws_id))
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        _fail("网络")
    _run(ctx.runner, [config.BIN["systemctl"], "start", net_unit], "网络", timeout=60)
    if not _is_net_up(systemctl_show(ctx.runner, net_unit)):
        _fail("网络")
    # 配了代理出口的套：网络一起来就先装出口规则（不等后面），之后这里以 root 做的检查也被限制在内网里。
    # 不做「出网检查」：它要直连公网地址（1.1.1.1 等），会从服务器自己的 IP 出去——配了代理的套一个包都不能直连（2026-11-23）。
    # 代理通不通由转发程序自己测（页面上的延迟），代理不通也不拦着启动（管理员要进得去）。
    rec = ctx.store.get(ws_id) or {}
    guarded = bool(rec.get("egressType"))
    if guarded:
        egress.install_rules(ctx, ws_id, rec)
    # 别的防火墙表在转发钩子上默认丢弃时，先放行我们的网卡，再检查出网（见 compat.py）
    compat.apply(ctx)
    if not guarded and not _net_reachable(ctx, info["netns"]):
        raise CtlError(errors.STEP_FAILED, "网络", compat.diagnosis(ctx) or "这一步失败")
    _isolate(ctx, ws_id, info["netns"])
    # 配了代理出口的套：规则、转发程序都要在工作区的任何代码运行之前就位。没配就什么都不做。
    egress.ensure(ctx, ws_id)


def _start_simple(ctx, unit, step):
    _run(ctx.runner, [config.BIN["systemctl"], "start", unit], step, timeout=60)
    running = _wait_running(ctx, unit, 30)
    if running is None:
        _fail(step)
    ctx.sleep(3)
    running = systemctl_show(ctx.runner, unit)
    if not _is_simple_running(running):
        _fail(step)
    _check_environ(ctx, running)


def start_desktop(ctx, ws_id, rec, rdp_entry=True):
    """桌面：先把 RDP 的材料和四个单元补齐（rdp.ensure），再按 桌面 → xrdp → 命名空间内的 RDP 端口 → 主机转发 → noVNC 的顺序起，
    每一步和 orca-ide 那一组检查一一对应。xrdp 不以 wsNN 运行（隔离收紧 3）。
    rdp_entry=False：管理员关掉了远程桌面入口（设计 19），xrdp、RDP 转发和浏览器桌面（noVNC）都不起，只有桌面本身。
    浏览器桌面是远程桌面入口的一部分（设计 21）：入口关着，就没有任何从外面进到桌面的路。"""
    info = derive_for(ctx, ws_id)
    rdp.ensure(ctx, ws_id, rec)
    _start_simple(ctx, info["desktopUnit"], "桌面服务")
    if rdp_entry:
        start_rdp_entry(ctx, ws_id)


def start_rdp_entry(ctx, ws_id):
    """远程桌面入口：xrdp → 命名空间内的 RDP 端口 → 主机上的转发 → 浏览器里的桌面（noVNC）。桌面要已经在跑。"""
    info = derive_for(ctx, ws_id)
    rdp_port = info["rdpPort"]
    _start_simple(ctx, info["xrdpUnit"], "桌面服务")
    _check_port(ctx, info, config.RDP_NS_PORT, step="桌面服务", host_port=rdp_port,
                wait=_DESKTOP_PORT_WAIT_SECONDS)
    _run(ctx.runner, [config.BIN["systemctl"], "start", info["rdpUnit"]], "桌面转发", timeout=30)
    _check_proxy(ctx, info["rdpUnit"], rdp_port, step="桌面转发")
    # 浏览器里的桌面（noVNC，设计 17）：在 Xvnc 起来之后，只多一个主机上的回环端口。
    # 软件包（websockify、novnc）还没装的服务器跳过它：桌面和 RDP 照常用。
    if rdp.novnc_ready(ctx):
        _run(ctx.runner, [config.BIN["systemctl"], "start", info["novncUnit"]], "桌面转发", timeout=30)
        _check_proxy(ctx, info["novncUnit"], info["novncPort"], step="桌面转发", any_pid=True)


def desktop_units(ctx, info, rdp_entry=True, desktop=True):
    """要 enable 的桌面单元。noVNC 属于远程桌面入口（设计 21），单元文件在才算。"""
    units = []
    if desktop:
        units.append(info["desktopUnit"])
    if rdp_entry:
        units += [info["xrdpUnit"], info["rdpUnit"]]
        if _novnc_unit_exists(ctx, info):
            units.append(info["novncUnit"])
    return units


def _novnc_unit_exists(ctx, info):
    return bool(ctx.files.is_regular_file(config.SYSTEMD_DIR + "/" + info["novncUnit"]))


def _start_steps(ctx, ws_id, port, desktop=False, rdp_entry=True):
    info = derive_for(ctx, ws_id)
    net_unit, svc_unit, proxy_unit = info["units"]
    ensure_network(ctx, ws_id)
    start_service_and_proxy(ctx, ws_id, port)
    enable = [net_unit, svc_unit, proxy_unit]
    if desktop:
        start_desktop(ctx, ws_id, ctx.store.get(ws_id), rdp_entry=rdp_entry)
        # 单元文件要先由 start_desktop（rdp.ensure）补齐，noVNC 的在不在才查得准
        enable += desktop_units(ctx, info, rdp_entry=rdp_entry)
    _run(ctx.runner, [config.BIN["systemctl"], "enable", *enable], "启用单元", timeout=30)


def _capacity_ok(ctx, ws_id, svc_unit):
    if not hoststatus.check_firewall(ctx.runner)[0]:
        raise CtlError(errors.PRECONDITION, "整机准备", "防火墙基线不在")
    # 工作区和通讯区各数各的：通讯区单独用 MAX_SHARED，不占工作区的 MAX_RUNNING 名额（设计 23 第 12.2 节）
    comm = role.is_comm(ctx.store.get(ws_id))
    if comm:
        feats = features.read(ctx.files)
        if not feats["comm"]:
            # 安装时没选通讯区（设计 28）。setup.sh 在还有通讯区时不肯关，走到这里多半是手改了 limits.conf
            raise CtlError(errors.PRECONDITION, "整机准备", features.describe(feats) + "，通讯区不能启动")
        limit = hoststatus.read_max_shared(ctx.files)
        if limit is None:
            raise CtlError(errors.PRECONDITION, "整机准备", "通讯区运行上限配置无效")
    else:
        limit = hoststatus.read_max_running(ctx.files)
        if limit is None:
            raise CtlError(errors.PRECONDITION, "整机准备", "运行上限配置无效")
    running = hoststatus.running_by_role(ctx.runner, ctx.store.records())["comm" if comm else "work"]
    already = _is_simple_running(systemctl_show(ctx.runner, svc_unit))
    if not already and running >= limit:
        raise CtlError(errors.PRECONDITION, "整机准备", "已达到通讯区同时运行上限" if comm else "已达到同时运行上限")
    # 内存不能超分：超了内核会把进程杀掉。运行中各套已分配的内存之和，加上这一套，不能超过整机可分配的。
    # CPU 限额只是上限，不是预留，可以重叠，所以不在这里检查。
    if not already:
        rec = ctx.store.get(ws_id) or {}
        if role.is_comm(rec):
            # 通讯区是共享型（设计 24）：不占独占额度，只看整机现在实际可用的内存够不够它的软上限
            if not resources.comm_start_ok(ctx.files, resources.memory_of(rec)):
                raise CtlError(errors.PRECONDITION, "整机准备", "内存不够：整机现在可用的内存不足以启动这个通讯区")
            return
        room = resources.allocatable_mb(ctx.files)
        used = resources.committed_mb(ctx.store.records(), exclude=ws_id)
        if used + resources.memory_of(rec) > room:
            raise CtlError(errors.PRECONDITION, "整机准备", "内存不够：运行中各套已分配的内存加上这一套，超过了整机可分配的内存")


def _prepare_comm(ctx, ws_id, rec):
    """通讯区启动前：drop-in 按这个版本重写（升级后第一次启动旧通讯区时，挂载点从 /run 挪进私有 /tmp，D1-5），
    控制目录和记录一致，再在没有通讯区在运行时删掉旧版本在主机 /run 上留下的空挂载点。"""
    try:
        changed = role.write(ctx, derive_for(ctx, ws_id))
        role.sync_control(ctx, ws_id, rec)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, "微信桥开关", "这一步失败")
    if changed:
        _run(ctx.runner, [config.BIN["systemctl"], "daemon-reload"], "重载 systemd", timeout=60)
    # 还有通讯区桌面在跑（比如这一套本来就在运行）时不删：删掉会把那边还挂着的旧绑定一起摘掉
    if hoststatus.running_by_role(ctx.runner, ctx.store.records())["comm"] == 0:
        role.remove_legacy_mount(ctx)


def start(cmd, ctx):
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] not in ("stopped", "failed", "running", "starting"):
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能启动")
    if not (config.PORT_MIN <= rec["port"] <= config.PORT_MAX):
        # 换了端口组，这一套还没挪过来（port-group 中途停了）。按旧端口起来，管理页面也读不了它的链接
        raise CtlError(errors.PRECONDITION, "端口", "端口不在这台服务器的端口组里，先执行 workspace-ctl port-group")
    _capacity_ok(ctx, ws_id, derive(ws_id)["units"][1])
    with locked_work(ctx.store, ws_id, "starting"):
        rec = ctx.store.get(ws_id)
        # 通讯区：桌面单元启动时要绑控制目录（微信桥的开关），先让它和记录一致（设计 19、24）
        if role.is_comm(rec):
            _prepare_comm(ctx, ws_id, rec)
        # 管理员关掉的组件（设计 19）不起：桌面关了连远程桌面入口一起不起
        desktop = _has_desktop(rec) and component_on(rec, "desktop")
        _start_steps(ctx, ws_id, rec["port"], desktop=desktop, rdp_entry=component_on(rec, "rdp"))
        # 文件通道（本机 Mutagen 同步用）是附加功能：起不来不影响工作区，状态里能看到
        if component_on(rec, "files"):
            files.start(ctx, ws_id, rec)
        # Orca 通道（设计 25）：开通了的通讯区，补齐并起它命名空间里的转发、再对账规则。起不来不拦着启动
        orcalink.ensure_forwarder(ctx, ws_id)
        ctx.store.set_state(ws_id, "running")
    return {"id": ws_id, "state": "running"}


def stop(cmd, ctx):
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] not in ("running", "stopped", "failed", "starting", "stopping"):
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能停止")
    info = derive_for(ctx, ws_id)
    _net, svc_unit, proxy_unit = info["units"]
    desktop = _has_desktop(rec)
    with locked_work(ctx.store, ws_id, "stopping"):
        if desktop:
            # 由外向内：先断开 noVNC 和 RDP 转发，再停 xrdp，最后停桌面；桌面里的 Chrome、智能体进程随单元一起结束。
            _run(ctx.runner, [config.BIN["systemctl"], "stop", info["novncUnit"]], "停止转发", timeout=60, ok=(0, 5))
            _run(ctx.runner, [config.BIN["systemctl"], "stop", info["rdpUnit"]], "停止转发", timeout=60, ok=(0, 5))
            _run(ctx.runner, [config.BIN["systemctl"], "stop", info["xrdpUnit"]], "停止服务", timeout=60, ok=(0, 5))
            _run(ctx.runner, [config.BIN["systemctl"], "stop", info["desktopUnit"]], "停止服务", timeout=60, ok=(0, 5))
        # 文件通道先停：同步的连接断开，Mutagen 会自己重试，工作区再启动时恢复
        files.stop(ctx, ws_id)
        orcalink.stop_forwarder(ctx, ws_id)
        _run(ctx.runner, [config.BIN["systemctl"], "stop", proxy_unit], "停止转发", timeout=60, ok=(0, 5))
        _run(ctx.runner, [config.BIN["systemctl"], "stop", svc_unit], "停止服务", timeout=60, ok=(0, 5))
        # 代理出口的转发程序最后停（工作区的进程都没了再停）；规则留着，命名空间还在，所以没有空窗。
        egress.stop_forwarder(ctx, ws_id)
        # D-01：disable 转发和工作区服务（有桌面的再加上桌面和 RDP 转发）。不停、不 disable 网络单元。
        disable = [svc_unit, proxy_unit]
        if desktop:
            disable += [info["desktopUnit"], info["xrdpUnit"], info["rdpUnit"]]
            # 不存在的单元 disable 会返回 1：升级前启动、还没有 noVNC 单元的套停止时不能因此失败
            if _novnc_unit_exists(ctx, info):
                disable.append(info["novncUnit"])
        _run(ctx.runner, [config.BIN["systemctl"], "disable", *disable],
             "停用单元", timeout=30, ok=(0, 5))
        ctx.store.set_state(ws_id, "stopped")
    return {"id": ws_id, "state": "stopped"}


def _user_exists(ctx, user):
    res = ctx.runner.run([config.BIN["getent"], "passwd", user], timeout=15)
    if res.returncode == 0 and res.stdout.startswith(user + ":"):
        return True
    return user in inventory.parse_ws_users(ctx.files.read_text(config.PASSWD_FILE))


def _listen_strings(ctx, port, netns=None):
    try:
        rows = _listeners(ctx, port, "端口", netns=netns)
    except CtlError:
        return []
    return ["%s:%d" % (addr, item_port) for addr, item_port, _line in rows]


def _derived_state(units, user_exists, host_listen, ns_listen):
    present = [unit["present"] for unit in units]
    if not any(present) and not user_exists:
        return "absent"
    net, svc, proxy = units
    one_loopback = len(host_listen) == 1 and host_listen[0].startswith("127.0.0.1:")
    if (_is_net_up({"ActiveState": net["active"], "SubState": net["sub"]})
            and _is_simple_running({"ActiveState": svc["active"], "SubState": svc["sub"]})
            and _is_simple_running({"ActiveState": proxy["active"], "SubState": proxy["sub"]})
            and one_loopback and ns_listen):
        return "running"
    if all(present) and svc["active"] == "inactive" and proxy["active"] == "inactive":
        return "stopped"
    return "failed"


def _desktop_status(ctx, rec, info):
    """桌面、xrdp 和 RDP 转发的现场。没装过桌面的套只返回 installed=False，不去查那几个单元。
    管理员关掉的部分（设计 19）不算进 ok：桌面关了 ok 恒为 True（这一套照样算运行中）；只关了远程桌面入口，
    就不看 xrdp、RDP 转发和它们的端口。"""
    if not _has_desktop(rec):
        return {"installed": False, "ok": False, "units": [], "listen": {"host": [], "ns": []},
                "novnc": {"deployed": False, "ok": False, "listen": []}, "on": False, "rdpOn": False}
    desktop_on = component_on(rec, "desktop")
    rdp_on = desktop_on and component_on(rec, "rdp")
    units = []
    for name in (info["desktopUnit"], info["xrdpUnit"], info["rdpUnit"]):
        shown = systemctl_show(ctx.runner, name)
        units.append({
            "name": name,
            "active": shown.get("ActiveState") or "unknown",
            "sub": shown.get("SubState") or "unknown",
            "load": shown.get("LoadState") or "unknown",
            "present": bool(ctx.files.is_regular_file(config.SYSTEMD_DIR + "/" + name)),
        })
    host_listen = _listen_strings(ctx, info["rdpPort"])
    ns_listen = _listen_strings(ctx, config.RDP_NS_PORT, netns=info["netns"])
    novnc = _novnc_status(ctx, info)
    running = lambda u: _is_simple_running({"ActiveState": u["active"], "SubState": u["sub"]})  # noqa: E731
    if not desktop_on:
        ok = True
    else:
        ok = running(units[0])
        if rdp_on:
            # 浏览器桌面（noVNC）属于远程桌面入口：入口关着它也是停着的，不能算失败。
            # 升级前装好、还在运行的套没有 noVNC 单元（停止再启动一次才会有），也不能因此判成失败
            ok = (ok and running(units[1]) and running(units[2])
                  and len(host_listen) == 1 and host_listen[0].startswith("127.0.0.1:")
                  and bool(ns_listen)
                  and (not novnc["deployed"] or novnc["ok"]))
    return {"installed": True, "ok": ok, "units": units, "listen": {"host": host_listen, "ns": ns_listen},
            "novnc": novnc, "on": desktop_on, "rdpOn": rdp_on}


def _novnc_status(ctx, info):
    """noVNC 转发的现场：单元文件在不在（老套没有）、有没有在跑、主机上是不是只在 127.0.0.1 听一个端口。"""
    name = info["novncUnit"]
    deployed = bool(ctx.files.is_regular_file(config.SYSTEMD_DIR + "/" + name))
    if not deployed:
        return {"deployed": False, "ok": False, "listen": []}
    shown = systemctl_show(ctx.runner, name)
    listen = _listen_strings(ctx, info["novncPort"])
    ok = (_is_simple_running(shown) and len(listen) == 1 and listen[0].startswith("127.0.0.1:"))
    return {"deployed": True, "ok": ok, "listen": listen}


def _agents_now(ctx, ws_id, rec):
    from . import agents  # agents 也用 lifecycle（起网络），这里晚一点导入
    return agents.agents_of(ctx, ws_id, rec)


def status(cmd, ctx):
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    info = derive_for(ctx, ws_id)
    units = []
    for name in info["units"]:
        shown = systemctl_show(ctx.runner, name)
        path = config.SYSTEMD_DIR + "/" + name
        units.append({
            "name": name,
            "active": shown.get("ActiveState") or "unknown",
            "sub": shown.get("SubState") or "unknown",
            "load": shown.get("LoadState") or "unknown",
            "present": bool(ctx.files.is_regular_file(path)),
        })
    port = rec["port"]
    host_listen = _listen_strings(ctx, port)
    ns_listen = _listen_strings(ctx, port, netns=info["netns"])
    if rec["state"] == "destroyed":
        # 保留家目录时用户还在、单元文件已经删除，按现场会误判成 failed。
        derived = "destroyed"
    else:
        derived = _derived_state(units, _user_exists(ctx, info["user"]), host_listen, ns_listen)
    desktop = _desktop_status(ctx, rec, info)
    if derived == "running" and desktop["installed"] and not desktop["ok"]:
        derived = "failed"
    # 代理出口的现场只是报告，不影响 derivedState：转发程序没在跑或上游代理挂了，这一套只是上不了网，
    # 它本身仍然在运行、管理员仍然进得去，不能因此把它标成失败（失败卡片会让人去「重试启动」，没有意义）。
    egress_status = egress.status(ctx, rec, info)
    agents_now = _agents_now(ctx, ws_id, rec)
    return {
        "id": ws_id,
        "port": port,
        "state": rec["state"],
        "derivedState": derived,
        "failedStep": rec["failedStep"],
        "cpus": resources.cpus_of(rec),
        "memoryMB": resources.memory_of(rec),
        "firewall": bool(hoststatus.check_firewall(ctx.runner)[0]),
        "units": units,
        "listen": {"host": host_listen, "ns": ns_listen},
        "rdpPort": info["rdpPort"],
        "novncPort": info["novncPort"],
        "setupVersion": rec["setupVersion"],
        "setupMissing": rec["setupMissing"],
        # 现场看的：智能体的命令还能不能用（装好以后又坏了，比如自己升级到一半断了）。见 agents.py
        "agentsBroken": [a["id"] for a in agents_now if a["state"] == "broken"],
        # 每个智能体的现场和版本（详情里的安装、更新、卸载按钮看它）
        "agents": agents_now,
        "desktop": desktop,
        "egress": egress_status,
        "identity": identity.status(ctx, info),
        "files": files.snapshot(ctx, ws_id, rec),
        "components": components_view(rec),
        "link": rec.get("link"),
        "xfer": rec.get("xfer"),
    }


_INVOCATION_ID = re.compile(r"[0-9a-f]{32}")


def _link_lines_of_current_run(ctx, unit):
    """本次运行里 Web client URL / Pairing URL 那几行；取不到返回空串。"""
    res = ctx.runner.run([
        config.BIN["systemctl"], "show", unit, "-p", "InvocationID", "--value", "--no-pager",
    ], timeout=30)
    invocation = res.stdout.strip() if res.returncode == 0 else ""
    if not _INVOCATION_ID.fullmatch(invocation):
        return ""
    res = ctx.runner.run([
        config.BIN["journalctl"], "_SYSTEMD_INVOCATION_ID=%s" % invocation,
        "-g", "^(Web client URL|Pairing URL): ", "-o", "cat", "--no-pager",
    ], timeout=60)
    # 不能加 -n：systemd 249 的 -n 和 -g 同时用时，是在最后 N 条日志里过滤，不是取最后 N 条匹配（客户现场踩到）。
    # -g 没有匹配时 journalctl 退出码是 1，当作没找到。
    return res.stdout if res.returncode == 0 else ""


def link(cmd, ctx):
    """取 journal 里最后一条形如 http://127.0.0.1:<本套端口> 的链接。

    路径和查询参数的具体写法要等 M-2 看到真实日志再定（D-03）。
    这里只按设计已经写明的形状匹配，不把日志正文写进错误信息。
    """
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    unit = derive(ws_id)["units"][1]
    pattern = re.compile(r"http://127\.0\.0\.1:%d(?:/[^\s\"'<>]*)?" % rec["port"])
    res = ctx.runner.run([
        config.BIN["journalctl"], "-u", unit, "-n", "300", "-o", "cat", "--no-pager",
    ], timeout=30)
    if res.returncode != 0:
        raise CtlError(errors.STEP_FAILED, "读取链接", "读取链接失败")
    journal = res.stdout
    found = list(pattern.finditer(journal))
    if not found:
        # orca-ide 只在启动时打一次链接；用久了、日志多了，那两行会被挤出最后 300 行。
        # 这时到本次运行（InvocationID）的全部日志里只挑这两行，不会拿到上一次运行的旧链接。
        journal = _link_lines_of_current_run(ctx, unit)
        found = list(pattern.finditer(journal))
    if not found:
        raise CtlError(errors.STEP_FAILED, "读取链接", "读取链接失败")
    text = found[-1].group(0)
    if not text or any(ch.isspace() for ch in text):
        raise CtlError(errors.STEP_FAILED, "读取链接", "读取链接失败")
    # 配对链接可以没有（老版本的 orca-ide、日志被轮转掉），没有时只返回浏览器链接。
    # 只认 orca://pair?<非空> 这一种形状，而且要**解码后核对**（pairing.valid，隔离评估 F-1）：工作区里的进程能往自己
    # 单元的 journal 写行，不核对的话它可以伪造一条指向外部地址的配对链接，管理员的 Orca 客户端会直接从他的电脑连出去。
    # 取最后一条**合法**的：伪造的行排在后面也盖不住真的那条；只有伪造的行就当没有配对链接。
    pairing = None
    for found_pair in reversed(list(_PAIRING.finditer(journal))):
        if pairing_check.valid(found_pair.group(0), rec["port"]):
            pairing = found_pair.group(0)
            break
    return LinkText(text, pairing)
