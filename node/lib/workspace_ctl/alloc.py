"""allocate：在分配锁里挑第一个空闲的编号和端口，写入 allocating 记录。

手工环境占着 10.200.0.0/24 和 6768 时，第一个能分到的是 ws02 和 6769。
写记录前再清点一次；两次结果不一致就不写。
"""

from . import config, errors, features, hoststatus, inventory, resources
from .errors import CtlError
from .state import derive

_STEP = "清点资源"
_MSG = "没有空闲的编号或端口"


def _must(runner, argv, timeout=30):
    res = runner.run(argv, timeout=timeout)
    if res.returncode != 0:
        raise CtlError(errors.STEP_FAILED, _STEP, "这一步失败")
    return res.stdout


def inspect(runner, files):
    """清点实际占用。任何一条外部命令失败都停止，不把失败当成「没有占用」。"""
    ip = config.BIN["ip"]
    ss = config.BIN["ss"]
    netns = inventory.parse_netns_list(_must(runner, [ip, "netns", "list"]))
    link_names = inventory.parse_link_names(_must(runner, [ip, "-o", "link"]))
    addr = _must(runner, [ip, "-4", "-o", "addr"])
    route = _must(runner, [ip, "-4", "route"])
    subnets = inventory.parse_subnets(addr) | inventory.parse_subnets(route)
    host_ports = {p for p in inventory.parse_listen_ports(_must(runner, [ss, "-Hltn"]))
                  if inventory._in_range(p)}
    ns_ports = set()
    for name in netns:
        out = _must(runner, [ip, "netns", "exec", name, ss, "-Hltn"])
        ns_ports.update(p for p in inventory.parse_listen_ports(out) if inventory._in_range(p))
    declared_ports, declared_subnets, _sources = inventory.scan_declared(files)
    users = inventory.parse_ws_users(_must(runner, [config.BIN["getent"], "passwd"]))
    # passwd 文件和 getent 取并集，任何一边出现都算占用。
    users = set(users) | set(inventory.parse_ws_users(files.read_text(config.PASSWD_FILE)))
    return {
        "netns": set(netns),
        "links": link_names,
        "subnets": subnets | set(declared_subnets),
        "ports": host_ports | ns_ports | set(declared_ports),
        "users": users,
    }


def _occupied_by_records(records):
    ids = set(records)
    ports = set()
    for rec in records.values():
        ports.add(rec["port"])
    return ids, ports


def select(runner, files, records):
    """返回 (ws_id, port, cidr)，没有则 None。records 里已有的编号和端口都算占用，含 homeKept。"""
    inv = inspect(runner, files)
    taken_ids, taken_ports = _occupied_by_records(records)
    # 管理员在 limits.conf 里声明的保留端口（例如他电脑上本机端口被别的程序占了）。
    # 配置写错时停下，不能当作「没有保留端口」继续分配。
    reserved = hoststatus.read_reserved_ports(files)
    if reserved is None:
        raise CtlError(errors.PRECONDITION, "整机准备", "保留端口配置无效")
    chosen_id = None
    for ws_id in config.IDS:
        info = derive(ws_id)
        if ws_id in taken_ids or ws_id in inv["users"] or ws_id in inv["netns"]:
            continue
        if info["hostVeth"] in inv["links"]:
            continue
        if info["octet"] in inv["subnets"]:
            continue
        chosen_id = ws_id
        break
    chosen_port = None
    for port in range(config.PORT_MIN, config.PORT_MAX + 1):
        if port in taken_ports or port in inv["ports"] or port in reserved:
            continue
        chosen_port = port
        break
    if chosen_id is None or chosen_port is None:
        return None
    return chosen_id, chosen_port, derive(chosen_id)["cidr"]


def run(ctx):
    # 资源请求先解析、先校验：不合法就一行都不写，也不去清点主机
    req = resources.parse_create(ctx.read_request())
    cpus, memory_mb, role = req["cpus"], req["memoryMB"], req["role"]
    resources.validate(cpus, memory_mb, ctx.files)
    if role == config.ROLE_COMM:
        feats = features.read(ctx.files)
        if not feats["comm"]:
            # 安装时没选通讯区（设计 28）：页面上本来就没有这个选项，这里再挡一道
            raise CtlError(errors.PRECONDITION, "分配", features.describe(feats) + "，不能建通讯区")
    with ctx.store.alloc_lock():
        records = ctx.store.records()
        if role == config.ROLE_COMM:
            _check_target(records, req["target"])
        first = select(ctx.runner, ctx.files, records)
        second = select(ctx.runner, ctx.files, ctx.store.records())
        if first is None or first != second:
            raise CtlError(errors.NO_RESOURCE, "分配", _MSG)
        ws_id, port, cidr = second
        user = req["user"]
        if user is not None:
            _check_user(ctx, records, user)
        ctx.store.create(ws_id, port, cpus, memory_mb, role=role, target=req["target"], contact=req["contact"], user=user)
    out = {"id": ws_id, "cidr": cidr, "port": port, "cpus": cpus, "memoryMB": memory_mb}
    if user is not None:  # 没指定时输出和以前一字不差
        out["user"] = user
    if role == config.ROLE_COMM:  # 工作区的输出和以前一字不差
        out.update({"role": role, "target": req["target"]})
    return out


def _check_user(ctx, records, user):
    """自己指定的用户名：别的套（含保留家目录的）没在用，系统里也没有同名的用户或组（不接管别人的账号，
    也不和以后建的 wsNN 撞名：像编号的名字在写法检查里就挡掉了）。"""
    if any(rec.get("user") == user for rec in records.values()):
        raise CtlError(errors.PRECONDITION, "分配", "这个用户名已经有别的工作区在用")
    for db in ("passwd", "group"):
        res = ctx.runner.run([config.BIN["getent"], db, user], timeout=15)
        if res.returncode == 0:
            raise CtlError(errors.PRECONDITION, "分配", "服务器上已经有这个用户名（或同名的组），换一个")
        if res.returncode != 2:
            raise CtlError(errors.STEP_FAILED, "分配", "这一步失败")


def _check_target(records, target):
    """通讯区连到的必须是一个已有的工作区（不是通讯区，也不是正在拆除的）。"""
    rec = records.get(target)
    if rec is None or rec.get("role", config.ROLE_WORK) != config.ROLE_WORK or rec.get("state") in ("destroying", "destroyed"):
        raise CtlError(errors.PRECONDITION, "分配", "目标工作区不存在，或者不是工作区")
