"""参数解析、子命令分派、输出和退出码。

标准输出只有一行 JSON。失败时 message 只用固定文字，不转发外部命令的输出。
"""

import json
import os
import select
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, TextIO

from . import agents, alloc, commpkgs, compat, components, compute, config, contacts, destroy, files, filelink, egress, errors, homefile, hostpkgs, hoststatus, identity, lifecycle, orcalink, portgroup, provision, resize, resources, setport, setup, wxmode
from .errors import CtlError
from .lifecycle import LinkText
from .runner import Files, Runner
from .state import Store
from .validate import parse_args


# 标准输入是管道时最多等这么久；写的人一直不写也不关，不能把特权程序卡住
STDIN_WAIT_SECONDS = 5


@dataclass
class Context:
    runner: object = field(default_factory=Runner)
    files: object = field(default_factory=Files)
    out: TextIO = None
    log_path: str = config.LOG_FILE
    require_root: bool = True
    harden: bool = True
    clock: Callable[[], float] = time.time
    store: object = None
    template_dir: str = config.TEMPLATE_DIR
    sleep: Callable = time.sleep
    monotonic: Callable = time.monotonic
    # 创建时的资源请求（一行 JSON）从这里读。None 表示不读（单元测试和不带输入的调用）
    stdin: object = None
    # 家目录的上一级（/home）。只有测试会换
    homes_root: str = config.HOMES_ROOT
    # agents.conf 所在的目录（status 按它知道该有哪些智能体）。只有测试会换
    setup_dir: str = config.SETUP_DIR

    def __post_init__(self):
        if self.store is None:
            self.store = Store(clock=self.clock)

    def read_request(self, limit=None):
        """读标准输入里的请求文本。没有输入、是终端、或者管道已关闭且是空的，返回 None 或空串（都表示用默认值）。

        管道一直不写也不关时，等 STDIN_WAIT_SECONDS 之后按「请求不合法」处理，不会卡住。
        """
        stream = self.stdin
        if stream is None:
            return None
        try:
            if stream.isatty():
                return None
        except (AttributeError, ValueError):
            pass
        try:
            fd = stream.fileno()
        except (AttributeError, OSError, ValueError):
            fd = None  # 内存里的流（测试）没有文件描述符，直接读
        if fd is not None:
            try:
                ready, _, _ = select.select([fd], [], [], STDIN_WAIT_SECONDS)
            except (OSError, ValueError):
                ready = []
            if not ready:
                raise CtlError(errors.USAGE, "参数校验", "资源参数不合法")
        try:
            return stream.read((limit or resources.MAX_REQUEST_BYTES) + 1)
        except (OSError, ValueError, UnicodeDecodeError):
            raise CtlError(errors.USAGE, "参数校验", "资源参数不合法")


def _host_status(cmd, ctx):
    return hoststatus.run(ctx.runner, ctx.files, ctx.store)


def _rdp_password(cmd, ctx):
    """这一套的远程桌面口令（管理页面卡片上的「复制桌面口令」，2026-11-17 管理员要的）。
    口令本来就不对这一套保密（它在这一套自己的家目录里）；这里只把它交给已经能管这一套的管理员。
    输出里有口令：ctl 的日志只记命令名、编号、退出码、步骤名，不记输出。"""
    rec = ctx.store.get(cmd.ws_id)
    if rec is None or rec.get("state") == "destroyed":
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    return {"id": cmd.ws_id, "password": homefile.rdp_password(ctx.homes_root, rec["user"])}


def _wxbridge_status(cmd, ctx):
    """通讯区里微信桥现在怎么样（页面上的「微信桥」一行，设计 24 第 3.5 节）。只读，只有固定的词和一个秒数。"""
    rec = ctx.store.get(cmd.ws_id)
    if rec is None or rec.get("state") == "destroyed":
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec.get("role") != config.ROLE_COMM:
        raise CtlError(errors.PRECONDITION, "状态", "只有通讯区有微信桥")
    return {"id": cmd.ws_id, **homefile.wxbridge_status(ctx.homes_root, rec["user"], ctx.clock())}


HANDLERS = {
    "host-status": _host_status,
    "allocate": lambda cmd, ctx: alloc.run(ctx),
    "host-packages": lambda cmd, ctx: hostpkgs.run(cmd, ctx),
    "comm-packages": lambda cmd, ctx: commpkgs.run(cmd, ctx),
    "fw-compat": lambda cmd, ctx: compat.run(cmd, ctx),
    "provision": lambda cmd, ctx: provision.run(cmd, ctx),
    "setup": lambda cmd, ctx: setup.run(cmd, ctx),
    "repair-agents": lambda cmd, ctx: agents.repair(cmd, ctx),
    "agent": lambda cmd, ctx: agents.job(cmd, ctx),
    "start": lambda cmd, ctx: lifecycle.start(cmd, ctx),
    "stop": lambda cmd, ctx: lifecycle.stop(cmd, ctx),
    "status": lambda cmd, ctx: lifecycle.status(cmd, ctx),
    "link": lambda cmd, ctx: lifecycle.link(cmd, ctx),
    "rdp-password": _rdp_password,
    "wxbridge-status": _wxbridge_status,
    "wxbridge-mode": lambda cmd, ctx: wxmode.set_mode(cmd, ctx),
    "destroy": lambda cmd, ctx: destroy.run(cmd, ctx),
    "set-port": lambda cmd, ctx: setport.run(cmd, ctx),
    "port-group": lambda cmd, ctx: portgroup.migrate(cmd, ctx),
    "set-component": lambda cmd, ctx: components.run(cmd, ctx),
    "orcalink": lambda cmd, ctx: orcalink.run(cmd, ctx),
    "filelink": lambda cmd, ctx: filelink.run(cmd, ctx),
    "compute": lambda cmd, ctx: compute.run(cmd, ctx),
    "set-egress": lambda cmd, ctx: egress.set_egress(cmd, ctx),
    "clear-egress": lambda cmd, ctx: egress.clear_egress(cmd, ctx),
    "test-egress": lambda cmd, ctx: egress.test_egress(cmd, ctx),
    "set-identity": lambda cmd, ctx: identity.set_identity(cmd, ctx),
    "set-resources": lambda cmd, ctx: resize.set_resources(cmd, ctx),
    "set-contacts": lambda cmd, ctx: contacts.set_contacts(cmd, ctx),
    "clear-identity": lambda cmd, ctx: identity.clear_identity(cmd, ctx),
    "set-sshkey": lambda cmd, ctx: files.set_sshkey(cmd, ctx),
    "clear-sshkey": lambda cmd, ctx: files.clear_sshkey(cmd, ctx),
    "files-info": lambda cmd, ctx: files.files_info(cmd, ctx),
    "files-list": lambda cmd, ctx: files.files_list(cmd, ctx),
}


def _emit(ctx, obj):
    out = ctx.out or sys.stdout
    out.write(json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    out.flush()


def _log(ctx, name, ws_id, code, step):
    """只写子命令名、编号、退出码、步骤名。参数没通过校验时不写原始参数。"""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ctx.clock()))
    line = "\t".join([stamp, name or "-", ws_id or "-", str(code), step or "-"]) + "\n"
    try:
        fd = os.open(
            ctx.log_path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
    except OSError:
        return
    try:
        os.write(fd, line.encode("utf-8"))
    except OSError:
        pass
    finally:
        os.close(fd)


def main(argv, ctx=None):
    ctx = ctx or Context()
    if ctx.harden:
        os.chdir("/")
        os.umask(0o022)
        if ctx.stdin is None:
            ctx.stdin = sys.stdin

    name = ws_id = None
    step = None
    quiet = False
    try:
        cmd = parse_args(argv)
        name, ws_id = cmd.name, cmd.ws_id
        if ctx.require_root and os.geteuid() != 0:
            raise CtlError(errors.PRECONDITION, "权限检查", "需要以 root 运行")
        # 端口组决定工作区端口和管理端口的范围，所有子命令都要先读它（读不出来就停，不能按 0 组猜）
        portgroup.apply(ctx.files)
        handler = HANDLERS.get(cmd.name)
        if handler is None:
            raise CtlError(errors.STEP_FAILED, "未实现", "该子命令在当前版本中尚未实现")
        data = handler(cmd, ctx)
        if isinstance(data, LinkText):
            # 链接只出现在标准输出里（第一行浏览器链接，第二行可选的 Orca 配对链接），
            # 不进 JSON，也不进日志。
            out = ctx.out or sys.stdout
            out.write(data.text + "\n")
            if data.pairing:
                out.write(data.pairing + "\n")
            out.flush()
        else:
            _emit(ctx, {"ok": True, "data": data})
            # 定时器每 30 秒跑一次 fw-compat：什么都没改就不写日志，不然一天 2880 行没有信息的记录
            quiet = (cmd.name == "fw-compat" and not data["added"] and not data["removed"]
                     and not data.get("netScripts"))
        code = errors.OK
    except CtlError as e:
        _emit(ctx, {"ok": False, "step": e.step, "code": e.code, "message": e.message})
        code, step = e.code, e.step
    except Exception:  # noqa: BLE001  任何意外都不把异常文字带到输出里
        step = "内部错误"
        _emit(ctx, {"ok": False, "step": step, "code": errors.STEP_FAILED, "message": "程序内部错误"})
        code = errors.STEP_FAILED

    if not quiet:
        _log(ctx, name, ws_id, code, step)
    return code
