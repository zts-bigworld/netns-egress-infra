"""setup：给这一套装环境——data 目录、桌面配置和口令、私有 Chrome、智能体。创建时紧跟在 provision 后面执行。

root 在这里只做三件事：起网络并做隔离自检（和 start 同一段代码）、启动一次性单元 wsNN-setup.service、
读它的退出码。家目录里的一切都由那个单元以 wsNN 身份在沙箱内创建：
- 特权程序不读、不写低权限用户能改的文件（NFR-06），所以不往家目录写、不 chown、也不读家目录里的状态文件；
- 工作区里的代码（包括 npm 的安装脚本）只在隔离自检通过之后才运行，并且只有这一套的权限。

退出码约定（见 templates/wsNN-setup.service）：0 全部装好；100 + 位掩码 = 只有这些智能体没装上；其他 = 失败。
智能体装不上不算创建失败（它们要联网，包的来源也可能核实不过），记在 setupMissing 里，可以再执行 setup 重试；
data、桌面配置和 Chrome 装不上则停在「环境安装」这一步（FR-11）。
"""

from . import commpkgs, config, errors, hostpkgs, hoststatus, lifecycle, role
from .errors import CtlError
from .state import derive, locked_work, derive_for

STEP = "环境安装"
_START_TIMEOUT = 1560  # 单元自己的 TimeoutStartSec 是 1500 秒


def _missing_from_status(code):
    """退出码 → 没装上的智能体。0 是全部装好；不在约定范围里返回 None（当作失败）。"""
    if code == 0:
        return []
    top = config.SETUP_PARTIAL_BASE + (1 << len(config.AGENT_IDS)) - 1
    if not (config.SETUP_PARTIAL_BASE < code <= top):
        return None
    mask = code - config.SETUP_PARTIAL_BASE
    return [name for bit, name in enumerate(config.AGENT_IDS) if mask & (1 << bit)]


def _exit_status(ctx, unit):
    res = ctx.runner.run([
        config.BIN["systemctl"], "show", unit, "-p", "Result", "-p", "ExecMainStatus", "--no-pager",
    ], timeout=15)
    if res.returncode != 0:
        raise CtlError(errors.STEP_FAILED, STEP, "读不到安装结果")
    values = {}
    for line in res.stdout.splitlines():
        key, sep, val = line.partition("=")
        if sep:
            values[key.strip()] = val.strip()
    status = values.get("ExecMainStatus", "")
    if values.get("Result") != "success" or not status.isdigit():
        raise CtlError(errors.STEP_FAILED, STEP, "环境安装没有成功")
    return int(status)


def run(cmd, ctx):
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] == "running":
        raise CtlError(errors.PRECONDITION, "状态", "先停止这一套再安装环境")
    if rec["state"] not in ("stopped", "failed"):
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能安装环境")
    if not hoststatus.check_os(ctx.files)[0] or not hoststatus.check_firewall(ctx.runner)[0]:
        raise CtlError(errors.PRECONDITION, "整机准备", "防火墙或系统检查未通过")
    info = derive_for(ctx, ws_id)
    if not ctx.files.is_regular_file(config.SYSTEMD_DIR + "/" + info["setupUnit"]):
        raise CtlError(errors.PRECONDITION, STEP, "先执行 provision")
    if not hostpkgs.status(ctx)["ready"]:
        raise CtlError(errors.PRECONDITION, "整机软件包", "整机软件包没有装好，先执行 host-packages")
    if role.is_comm(rec) and not commpkgs.status(ctx)["ready"]:
        raise CtlError(errors.PRECONDITION, commpkgs.STEP, "通讯区软件没有准备好，先执行 comm-packages")
    with locked_work(ctx.store, ws_id, "provisioning"):
        # 隔离自检通过之后才让工作区里的代码联网运行。
        lifecycle.ensure_network(ctx, ws_id)
        start = ctx.runner.run([config.BIN["systemctl"], "start", info["setupUnit"]], timeout=_START_TIMEOUT)
        if start.returncode != 0:
            raise CtlError(errors.STEP_FAILED, STEP, "环境安装没有成功")
        missing = _missing_from_status(_exit_status(ctx, info["setupUnit"]))
        if missing is None:
            raise CtlError(errors.STEP_FAILED, STEP, "环境安装没有成功")
        ctx.store.set_state(ws_id, "stopped", setup_version=config.SETUP_VERSION, setup_missing=missing)
    return {
        "id": ws_id,
        "state": "stopped",
        "setupVersion": config.SETUP_VERSION,
        "setupMissing": missing,
    }
