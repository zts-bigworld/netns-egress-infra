"""端口组（设计 18）：读这台服务器用哪一组端口；换组之后把已有工作区的端口挪到新的一组。

组号只来自管理服务的配置文件（config.MGR_CONFIG_FILE 的 portGroup），管理服务和本程序读的是同一个文件，不会各说各的。
没有这个文件（第一次安装、管理服务还没装）或者文件里没有 portGroup，就是 0 组，也就是原来的端口。
"""

import json

from . import config, errors, setport
from .errors import CtlError
from .validate import Command

_BAD = "端口组配置无效"


def read_group(files):
    text = files.read_text(config.MGR_CONFIG_FILE)
    if text is None:
        return 0
    try:
        doc = json.loads(text)
    except ValueError:
        raise CtlError(errors.PRECONDITION, "端口组", _BAD)
    if not isinstance(doc, dict):
        raise CtlError(errors.PRECONDITION, "端口组", _BAD)
    if "portGroup" not in doc:
        return 0
    group = doc["portGroup"]
    if type(group) is not int or group not in config.PORT_GROUPS:
        raise CtlError(errors.PRECONDITION, "端口组", _BAD)
    return group


def apply(files):
    config.use_port_group(read_group(files))


def _candidates(index):
    """同一个序号优先（ws01 原来是 6769，换到 1 组就是 7769），被占了再按顺序找。"""
    first = config.PORT_MIN + index
    return [first] + [p for p in range(config.PORT_MIN, config.PORT_MAX + 1) if p != first]


def _pick(ctx, ws_id, index):
    for port in _candidates(index):
        try:
            setport._reject_port(ctx, ws_id, port)
        except CtlError as e:
            # 只有「这个端口被保留或被占用」才换下一个；配置坏了之类的直接停
            if e.code == errors.PRECONDITION and e.step == "端口":
                continue
            raise
        return port
    raise CtlError(errors.NO_RESOURCE, "端口", "新的端口组里没有空闲端口")


def migrate(cmd, ctx):
    """把端口不在本机端口组里的工作区挪过来。已经在组里的不动，所以可以重复执行。

    已拆除的记录没有单元文件，不挪。有工作区正在创建、启动、停止或拆除时停下，不做一半：
    等它做完再执行一次即可。换端口复用 set-port（停止、改单元、运行中的重新启动）。
    """
    pending = []
    for ws_id, rec in sorted(ctx.store.records().items()):
        if rec["state"] == "destroyed":
            continue
        if config.PORT_MIN <= rec["port"] <= config.PORT_MAX:
            continue
        if rec["state"] not in ("running", "stopped", "failed"):
            raise CtlError(errors.PRECONDITION, "状态", "有工作区正在创建、启动、停止或拆除，等它做完再试")
        pending.append(ws_id)
    moved = []
    for ws_id in pending:
        rec = ctx.store.get(ws_id)
        old = rec["port"]
        group = config.group_of_port(old)
        if group is None:
            raise CtlError(errors.STEP_FAILED, "端口组", "记录里的端口不属于任何端口组")
        new = _pick(ctx, ws_id, old - config.group_ports(group)[0])
        setport.run(Command("set-port", ws_id, port=new), ctx)
        moved.append({"id": ws_id, "from": old, "to": new})
    return {"group": config.PORT_GROUP, "moved": moved}
