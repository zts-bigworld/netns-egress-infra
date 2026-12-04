"""智能体还能不能用（状态里的 agentsBroken），和只修智能体（repair-agents）。

2026-11-22 测试机 ws01：Claude Code 自己升级到一半断了，~/.npm-global/bin/claude 被 npm 挪成 .claude-XXXXXXXX，
包目录里的 bin/claude.exe 只剩 500 字节的占位文件。setupMissing 只记得安装那一刻的结果，看不出装好以后又坏了，
管理员要进终端才查得出来。所以：
- status 现场看每个智能体的命令：~/.npm-global/bin/<命令> 是指向包里的链接（或普通文件），最后那个文件是普通文件、
  可执行、属主是这一套，Claude Code 还要大于占位文件（install.cjs 也按 4096 字节判断是不是占位文件）。
- 只看链接和文件的属性，不读内容、不执行；从 /home 开始每一级都 O_NOFOLLOW，和 homefile 读口令同一套规则（NFR-06）。
  家目录本身打不开（还没建好、名字不对）就不报，免得误报。
- repair-agents 起 wsNN-agents.service：和 wsNN-setup.service 同一个脚本、同一套沙箱和网络，以这一套的用户运行，
  只重装命令运行不起来的（ws-setup.sh 的 WS_SETUP_MODE=agents）。root 不往家目录写任何东西。运行着也能做。
- 管理员 2026-11-22「我可以卸载、安装、更新这些智能体」：status 的 agents 给每个智能体的现场（能用 ok / 坏了 broken /
  没装 absent）和版本号；agent wsNN install|update|uninstall <id> 起 wsNN-agent@<动作>-<id>.service 只做这一个。
  「没装」= 命令和包目录都不在（没装过或卸载了），不算坏，卡片上不提示，「重装智能体」也不替管理员装回来。
"""

import json
import os
import re
import stat

from . import config, errors, hoststatus, lifecycle, render, role, setup
from .errors import CtlError
from .runner import UnmanagedFile
from .state import derive

STEP = "智能体"
UNIT_TEMPLATE = "wsNN-agents.service"
NPM_DIR = ".npm-global"
# Claude Code 的 bin/claude.exe 在 postinstall 换成真正的程序之前是一个几百字节的占位文件
_MIN_SIZE = {"claude": 4096}
_BIN_RE = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
_PART_RE = re.compile(r"[A-Za-z0-9@._+-]{1,128}\Z")
# npm 包名：可以带作用域（@scope/name），只有这些字符
_PKG_RE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,127}\Z")
# package.json 里的版本号：只认这种样子，别的当不知道
_VERSION_RE = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}[0-9A-Za-z.+-]{0,40}\Z")
_PKG_JSON_MAX = 65536
_START_TIMEOUT = 1560  # 单元自己的 TimeoutStartSec 是 1500 秒
_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_DIRECTORY


def unit_name(ws_id):
    return "%s-agents.service" % ws_id


def entries(text):
    """agents.conf 里会装的智能体：[(id, npm 包名, 命令名)]，按 config.AGENT_IDS 的顺序。读不懂的行跳过。"""
    found = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("|")
        if len(fields) != 5:
            continue
        agent_id, pkg, _ver, bin_name, _check = fields
        if (agent_id in config.AGENT_IDS and _BIN_RE.match(bin_name) and _PKG_RE.match(pkg)
                and agent_id not in found):
            found[agent_id] = (pkg, bin_name)
    return [(agent_id,) + found[agent_id] for agent_id in config.AGENT_IDS if agent_id in found]


def configured(text):
    """[(id, 命令名)]（entries 的简写）"""
    return [(agent_id, bin_name) for agent_id, _pkg, bin_name in entries(text)]


def _close(fd):
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


def _open_dirs(start_fd, parts):
    """从 start_fd 往下逐级打开目录，都不跟随符号链接。返回最后一级的描述符（调用方关）。start_fd 不关。"""
    fd = os.dup(start_fd)
    try:
        for part in parts:
            nfd = os.open(part, _FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        _close(fd)
        raise


_MAX_HOPS = 4


def _resolve(base, link):
    """相对 ~/.npm-global 的目录 base（各级名字）里的一个相对链接 link，解析成相对 ~/.npm-global 的各级名字。
    绝对路径、太长、名字不对、跑出 lib/node_modules 的，返回 None。"""
    if not link or link.startswith("/") or len(link) > 400:
        return None
    parts = list(base)
    for p in link.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if not parts:
                return None
            parts.pop()
            continue
        if not _PART_RE.match(p):
            return None
        parts.append(p)
    if len(parts) < 3 or parts[:2] != ["lib", "node_modules"]:
        return None
    return parts


def _usable(npm_fd, bin_name, uid, min_size):
    """~/.npm-global/bin/<命令> 最后落到的文件能不能用。链接跟着走（最多 _MAX_HOPS 次，只认相对的、
    不出 lib/node_modules 的）：Grok 的包里 bin/grok 本身又是指向 ./grok-native 的链接（2026-11-22 测试机误报）。
    每一级目录都 O_NOFOLLOW 打开，链接只用 readlink 读出来自己解析，不让内核去跟。"""
    parts = ["bin", bin_name]
    for _hop in range(_MAX_HOPS + 1):
        fd = None
        try:
            fd = _open_dirs(npm_fd, parts[:-1])
            st = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                parts = _resolve(parts[:-1], os.readlink(parts[-1], dir_fd=fd))
                if parts is None:
                    return False
                continue
        except FileNotFoundError:
            return False
        finally:
            _close(fd)
        return (stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111) and st.st_uid == uid
                and st.st_size >= min_size)
    return False


def _exists(npm_fd, parts):
    """~/.npm-global 下的这一项在不在（是什么都算，链接也算；路径上的目录不跟随链接）。"""
    fd = None
    try:
        fd = _open_dirs(npm_fd, parts[:-1])
        os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False
    finally:
        _close(fd)


def _version(npm_fd, pkg_parts, uid):
    """包目录里 package.json 的 version。只读这一个小文件：普通文件、属主是这一套、不超过 64 KB，版本号要像版本号。
    读不到、看不懂返回 None。"""
    fd = f = None
    try:
        fd = _open_dirs(npm_fd, pkg_parts)
        f = os.open("package.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
        st = os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > _PKG_JSON_MAX:
            return None
        data = os.read(f, _PKG_JSON_MAX + 1)
        if len(data) > _PKG_JSON_MAX:
            return None
        value = json.loads(data.decode("utf-8")).get("version")
    except (OSError, ValueError, UnicodeDecodeError, AttributeError):
        return None
    finally:
        _close(f)
        _close(fd)
    return value if isinstance(value, str) and _VERSION_RE.match(value) else None


def inspect(homes_root, home_name, wanted):
    """wanted 是 entries() 的结果。返回 [{"id", "state", "version"}]：state 是 ok（命令能用）、broken（命令或包目录在，
    但用不了，比如升级到一半断了）、absent（都不在：没装过或卸载了）。家目录打不开返回 None（不知道，不报）。"""
    root_fd = home_fd = npm_fd = None
    try:
        try:
            root_fd = os.open(homes_root, _FLAGS)
            home_fd = os.open(home_name, _FLAGS, dir_fd=root_fd)
            uid = os.fstat(home_fd).st_uid
        except OSError:
            return None
        try:
            npm_fd = os.open(NPM_DIR, _FLAGS, dir_fd=home_fd)
        except FileNotFoundError:
            return [{"id": agent_id, "state": "absent", "version": None} for agent_id, _pkg, _bin in wanted]
        except OSError:
            return [{"id": agent_id, "state": "broken", "version": None} for agent_id, _pkg, _bin in wanted]
        out = []
        for agent_id, pkg, bin_name in wanted:
            pkg_parts = ["lib", "node_modules"] + pkg.split("/")
            try:
                ok = _usable(npm_fd, bin_name, uid, _MIN_SIZE.get(agent_id, 1))
            except OSError:
                ok = False
            try:
                present = _exists(npm_fd, ["bin", bin_name]) or _exists(npm_fd, pkg_parts)
            except OSError:
                present = True
            state = "ok" if ok else ("broken" if present else "absent")
            version = _version(npm_fd, pkg_parts, uid) if state != "absent" else None
            out.append({"id": agent_id, "state": state, "version": version})
        return out
    finally:
        for fd in (npm_fd, home_fd, root_fd):
            _close(fd)


def broken(homes_root, home_name, wanted):
    """wanted 是 entries() 的结果。坏了的智能体 id；家目录打不开返回 None。"""
    found = inspect(homes_root, home_name, wanted)
    return None if found is None else [a["id"] for a in found if a["state"] == "broken"]


def _wanted(ctx):
    path = os.path.join(ctx.setup_dir, "agents.conf")
    return entries(ctx.files.read_text(path))


def checked(rec):
    """哪些套要看智能体：工作区（通讯区不装智能体）、环境装过、没拆除。"""
    return (rec is not None and not role.is_comm(rec) and rec.get("state") != "destroyed"
            and type(rec.get("setupVersion")) is int and rec["setupVersion"] >= 1)


def agents_of(ctx, ws_id, rec):
    """status 里的 agents：每个智能体的现场。不看的套、看不了的时候是空的。"""
    if not checked(rec):
        return []
    try:
        result = inspect(ctx.homes_root, derive(ws_id, rec.get("user"))["user"], _wanted(ctx))
    except (OSError, CtlError):
        return []
    return result or []


def status_of(ctx, ws_id, rec):
    """status 里的 agentsBroken：坏了的智能体 id（按固定顺序）。没装的不算。"""
    return [a["id"] for a in agents_of(ctx, ws_id, rec) if a["state"] == "broken"]


def _exit_status(ctx, unit, message="重装没有成功"):
    res = ctx.runner.run([
        config.BIN["systemctl"], "show", unit, "-p", "Result", "-p", "ExecMainStatus", "--no-pager",
    ], timeout=15)
    values = {}
    for line in res.stdout.splitlines() if res.returncode == 0 else ():
        key, sep, val = line.partition("=")
        if sep:
            values[key.strip()] = val.strip()
    status = values.get("ExecMainStatus", "")
    if values.get("Result") != "success" or not status.isdigit():
        raise CtlError(errors.STEP_FAILED, STEP, message)
    return int(status)


def _write_unit(ctx, ws_id, rec, unit_file=None, template=UNIT_TEMPLATE):
    """单元文件按现在的模板写（老套没有，内容一样就不写）。改了返回 True。"""
    path = os.path.join(config.SYSTEMD_DIR, unit_file or unit_name(ws_id))
    text = render.render_template(ctx.template_dir, template, ws_id, rec["port"],
                                  rec.get("cpus"), rec.get("memoryMB"), user=rec["user"])
    if ctx.files.read_text(path) == text:
        return False
    try:
        ctx.files.write_managed(path, text, 0o644)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, "生成单元", "这一步失败")
    return True


def _precheck(ctx, ws_id, what):
    rec = ctx.store.get(ws_id)
    if rec is None or rec["state"] == "destroyed":
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if role.is_comm(rec):
        raise CtlError(errors.PRECONDITION, STEP, "通讯区不装智能体")
    if type(rec.get("setupVersion")) is not int or rec["setupVersion"] < 1:
        raise CtlError(errors.PRECONDITION, STEP, "这一套还没有安装环境，先安装环境")
    if rec["state"] not in ("running", "stopped"):
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能" + what)
    if not hoststatus.check_os(ctx.files)[0] or not hoststatus.check_firewall(ctx.runner)[0]:
        raise CtlError(errors.PRECONDITION, "整机准备", "防火墙或系统检查未通过")


def _run_unit(ctx, ws_id, rec, unit, unit_file, template, what):
    """单元文件按需写好、停着的套先起网络过隔离自检，再起这个一次性单元。返回退出码。调用方持有编号锁。"""
    if _write_unit(ctx, ws_id, rec, unit_file, template):
        lifecycle._run(ctx.runner, [config.BIN["systemctl"], "daemon-reload"], "重载 systemd", timeout=60)
    if rec["state"] == "stopped":
        # 停着的套：和 setup 一样，先起网络、过隔离自检，工作区里的代码（npm 的安装脚本）才能运行
        lifecycle.ensure_network(ctx, ws_id)
    res = ctx.runner.run([config.BIN["systemctl"], "start", unit], timeout=_START_TIMEOUT)
    if res.returncode != 0:
        raise CtlError(errors.STEP_FAILED, STEP, what + "没有成功")
    return _exit_status(ctx, unit, what + "没有成功")


def repair(cmd, ctx):
    """workspace-ctl repair-agents wsNN：只重装坏了的智能体（没装的不装）。运行中、已停止的工作区都可以。
    不改这一套的状态（运行中的照样运行）；结束后把还没装上的记进 setupMissing。"""
    ws_id = cmd.ws_id
    _precheck(ctx, ws_id, "重装智能体")
    unit = unit_name(ws_id)
    with ctx.store.id_lock(ws_id):
        rec = ctx.store.get(ws_id)
        if rec is None or rec["state"] not in ("running", "stopped"):
            raise CtlError(errors.PRECONDITION, "状态", "当前状态不能重装智能体")
        missing = setup._missing_from_status(_run_unit(ctx, ws_id, rec, unit, None, UNIT_TEMPLATE, "重装"))
        if missing is None:
            raise CtlError(errors.STEP_FAILED, STEP, "重装没有成功")
        ctx.store.set_state(ws_id, rec["state"], setup_missing=missing)
    rec = ctx.store.get(ws_id)
    return {"id": ws_id, "setupMissing": missing, "agentsBroken": status_of(ctx, ws_id, rec),
            "agents": agents_of(ctx, ws_id, rec)}


JOB_TEMPLATE = "wsNN-agent@.service"
_ACTION_WORD = {"install": "安装", "update": "更新", "uninstall": "卸载"}


def job_unit_file(ws_id):
    return "%s-agent@.service" % ws_id


def job(cmd, ctx):
    """workspace-ctl agent wsNN install|update|uninstall codex|claude|grok：页面上每个智能体的按钮。
    起 wsNN-agent@<动作>-<id>.service（ws-setup.sh 的 WS_SETUP_MODE=agent），只做这一个。运行中、已停止的都可以，状态不变。
    做成了就把这个智能体从 setupMissing 里去掉（装上了，或者是管理员自己卸载的，都不再是「没装上」）。"""
    ws_id, action, agent_id = cmd.ws_id, cmd.option, cmd.component
    if action not in _ACTION_WORD or agent_id not in ("codex", "claude", "grok"):
        raise CtlError(errors.USAGE, "参数校验", "参数不合法")
    what = _ACTION_WORD[action]
    _precheck(ctx, ws_id, what + "智能体")
    unit = "%s-agent@%s-%s.service" % (ws_id, action, agent_id)
    with ctx.store.id_lock(ws_id):
        rec = ctx.store.get(ws_id)
        if rec is None or rec["state"] not in ("running", "stopped"):
            raise CtlError(errors.PRECONDITION, "状态", "当前状态不能%s智能体" % what)
        if _run_unit(ctx, ws_id, rec, unit, job_unit_file(ws_id), JOB_TEMPLATE, what) != 0:
            raise CtlError(errors.STEP_FAILED, STEP, what + "没有成功")
        missing = [m for m in rec.get("setupMissing") or [] if m != agent_id]
        ctx.store.set_state(ws_id, rec["state"], setup_missing=missing)
    rec = ctx.store.get(ws_id)
    return {"id": ws_id, "agent": agent_id, "action": action, "setupMissing": missing,
            "agentsBroken": status_of(ctx, ws_id, rec), "agents": agents_of(ctx, ws_id, rec)}
