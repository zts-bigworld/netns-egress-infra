"""每套工作区自己的环境特征：machine-id、时区、语言、屏幕分辨率。

设计见 docs/02-设计/12-环境特征设计.md。同一台服务器上的几套工作区默认看到同一台机器；这里让每套有自己的一组：
- machine-id：写在 root 专用的 /etc/workspace-mgr/identity/wsNN/machine-id，单元里只读绑定到这一套的 /etc/machine-id。
- 时区、语言、分辨率：写在同一目录的 env 文件里，单元用 EnvironmentFile=- 读它。
单元模板对所有套一样（文件不存在就跳过），所以这里只写文件，不重新渲染单元，也不需要 daemon-reload。

- set-identity：只能在停止或失败时做。请求从标准输入的一行 JSON 来，键都可省略（省略的保持原值）。
- clear-identity：删掉这一套的特征目录，回到和主机一样。
- machine-id 本身只写在那个文件里（0644，所在目录 0700 root）：不进 state.json、日志、错误信息，set/clear 的返回里也没有；
  只有 status（详情）会读出来给管理员看（管理员 2026-11-07 要求页面显示机器码）。
"""

import json
import re
import secrets

from . import config, errors
from .errors import CtlError, UsageError
from .state import derive, derive_for

STEP = "环境特征"
_BAD = "环境特征参数不合法"
_ALLOWED_STATES = ("stopped", "failed")
_KEYS = frozenset(("machineId", "timezone", "locale", "screen"))
FILES = ("machine-id", "env")  # 这个目录里本系统写的文件名；拆除和清除按这个删
# machine-id 要 0644：它被只读绑定到这一套的 /etc/machine-id，以 wsNN 运行的程序（libdbus、Chrome、微信等）必须读得到，
# 0600 时它们报 Permission denied，libdbus 直接 abort（2026-11-15 在 ws02 实测）。别的套仍然读不到它：上面两级目录都是 0700 root。
# env 只给 systemd（root）读，保持 0600。
MODES = {"machine-id": 0o644, "env": 0o600}

# 时区名：1 到 3 段，每段字母数字和 _+-。不含点，所以 zone.tab、tzdata.zi 这类文件进不来。
_TZ_RE = re.compile(r"[A-Za-z0-9_+-]{1,40}(?:/[A-Za-z0-9_+-]{1,40}){0,2}", re.ASCII)
_NOT_ZONES = frozenset(("leapseconds", "posixrules", "tzdata", "iso3166", "zone", "zone1970"))
_LOCALE_RE = re.compile(r"[A-Za-z]{1,8}(?:_[A-Z]{2})?(?:\.[A-Za-z0-9-]{1,16})?", re.ASCII)
_SCREEN_RE = re.compile(r"([1-9][0-9]{2,3})x([1-9][0-9]{2,3})", re.ASCII)
_HEX32_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SCREEN_W = (800, 3840)
_SCREEN_H = (600, 2160)


def _bad():
    raise UsageError(_BAD)


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


# ---------------------------------------------------------------- 校验

def parse_request(text):
    """标准输入的内容 → 校验过的 dict（只含给出的键）。任何不对都是同一句固定的话，不回显原文。"""
    if not isinstance(text, str) or not text.strip():
        _bad()
    if len(text.encode("utf-8", "replace")) > config.IDENTITY_MAX_REQUEST_BYTES:
        _bad()
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        _bad()
    if type(data) is not dict or not set(data) <= _KEYS:
        _bad()
    out = {}
    if "machineId" in data:
        value = data["machineId"]
        if value != "random" and (type(value) is not str or not _HEX32_RE.fullmatch(value) or value == "0" * 32):
            _bad()
        out["machineId"] = value
    if "timezone" in data:
        value = data["timezone"]
        if type(value) is not str or not _TZ_RE.fullmatch(value) or value in _NOT_ZONES:
            _bad()
        out["timezone"] = value
    if "locale" in data:
        value = data["locale"]
        if type(value) is not str or len(value) > 32 or not _LOCALE_RE.fullmatch(value):
            _bad()
        out["locale"] = value
    if "screen" in data:
        value = data["screen"]
        match = _SCREEN_RE.fullmatch(value) if type(value) is str else None
        if match is None:
            _bad()
        width, height = int(match.group(1)), int(match.group(2))
        if not (_SCREEN_W[0] <= width <= _SCREEN_W[1]) or not (_SCREEN_H[0] <= height <= _SCREEN_H[1]):
            _bad()
        out["screen"] = value
    return out


def _locale_key(name):
    """locale -a 打印的是 en_US.utf8，写的人常写 en_US.UTF-8：代码集部分去掉连字符、转小写再比。"""
    base, dot, codeset = name.partition(".")
    return base + dot + codeset.lower().replace("-", "")


def _check_locale(ctx, locale):
    if locale == config.IDENTITY_DEFAULTS["locale"]:
        return  # C.UTF-8 是 Ubuntu 自带的
    res = ctx.runner.run([config.BIN["locale"], "-a"], timeout=15)
    if res.returncode != 0:
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
    have = {_locale_key(line.strip()) for line in res.stdout.splitlines() if line.strip()}
    if _locale_key(locale) not in have:
        raise UsageError("这台服务器上没有这个语言环境，要先在主机上生成")


def _check_timezone(ctx, timezone):
    if not ctx.files.is_regular_file(config.ZONEINFO_DIR + "/" + timezone):
        raise UsageError("没有这个时区")


# ---------------------------------------------------------------- 内容

def env_text(values):
    """给单元的 EnvironmentFile 读的内容。值都过了上面的白名单，不会含空格、引号或换行。"""
    locale = values["locale"]
    lines = [config.MANAGED_MARKER, "TZ=%s" % values["timezone"], "LANG=%s" % locale]
    if not locale.startswith("C"):
        lang = locale.split(".", 1)[0]  # en_US.UTF-8 → en_US:en（Chrome 和 gettext 都认 LANGUAGE）
        lines.append("LANGUAGE=%s:%s" % (lang, lang.split("_", 1)[0]))
    lines.append("WS_SCREEN=%s" % values["screen"])
    return "\n".join(lines) + "\n"


def current(rec):
    """这一套现在生效的值：设置过的用设置的，没设置过的是默认值。"""
    stored = rec.get("identity")
    values = dict(config.IDENTITY_DEFAULTS)
    if stored:
        values.update({key: stored[key] for key in ("timezone", "locale", "screen")})
    return values


def summary(rec):
    """给接口和页面看的摘要：不含 machine-id，只说有没有设过。"""
    stored = rec.get("identity")
    values = current(rec)
    return {
        "configured": bool(stored),
        "timezone": values["timezone"],
        "locale": values["locale"],
        "screen": values["screen"],
        "machineIdSet": bool(stored and stored["machineIdSet"]),
    }


# ---------------------------------------------------------------- 文件

def _paths(info):
    return {name: "%s/%s" % (info["identityDir"], name) for name in FILES}


def _machine_ids_in_use(ctx, ws_id):
    """主机自己的，加上别的套已经设过的。"""
    used = set()
    host = ctx.files.read_text("/etc/machine-id")
    if host:
        used.add(host.strip())
    for other_id in ctx.store.records():
        if other_id == ws_id:
            continue
        text = ctx.files.read_text(_paths(derive(other_id))["machine-id"])
        if text:
            used.add(text.strip())
    return used


def _choose_machine_id(ctx, ws_id, wanted):
    used = _machine_ids_in_use(ctx, ws_id)
    if wanted == "random":
        for _ in range(8):
            candidate = secrets.token_hex(16)
            if candidate not in used and candidate != "0" * 32:
                return candidate
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
    if wanted in used:
        raise UsageError("machine-id 不能和主机或别的套相同")
    return wanted


def remove_files(ctx, info):
    """删这一套特征目录里本系统写的文件，再删目录。本来就没有不算失败；目录里有别的东西就留着目录。"""
    paths = _paths(info)
    for name in FILES:
        ctx.files.remove_plain(paths[name])
    try:
        ctx.files.remove_dir(info["identityDir"])
    except OSError:
        pass


def _read_machine_id(ctx, path):
    text = ctx.files.read_text(path)
    value = text.strip() if text else ""
    return value if _HEX32_RE.fullmatch(value) else None


def _clean_line(text, limit=120):
    """第一行、去空白、只留可打印字符；不合格或空是 None。给页面显示的主机信息，不信任内容的形状。"""
    if not text:
        return None
    line = text.splitlines()[0].strip() if text.strip() else ""
    if not line or len(line) > limit or any(ord(ch) < 32 or ord(ch) == 127 for ch in line):
        return None
    return line


def _os_name(ctx):
    for line in (ctx.files.read_text(config.OS_RELEASE) or "").splitlines():
        if line.startswith("PRETTY_NAME="):
            return _clean_line(line.split("=", 1)[1].strip().strip('"'))
    return None


def _cpu_model(ctx):
    for line in (ctx.files.read_text("/proc/cpuinfo") or "").splitlines():
        if line.startswith("model name"):
            return _clean_line(line.partition(":")[2])
    return None


def _mem_total_mb(ctx):
    for line in (ctx.files.read_text("/proc/meminfo") or "").splitlines():
        match = re.match(r"MemTotal:\s+(\d{1,12}) kB\Z", line)
        if match:
            return int(match.group(1)) // 1024
    return None


def facts(ctx):
    """这一套看到的、和主机一样的东西：主机名、内核、系统、CPU、内存、主机的时区。
    machine-id 以外的几项设置了也不会变（主机名、CPU 型号、内核做不到每套不同），页面把它们和「独立」的几项并排给管理员看。"""
    cpus = ctx.files.cpu_count()
    return {
        "hostname": _clean_line(ctx.files.read_text("/proc/sys/kernel/hostname")),
        "kernel": _clean_line(ctx.files.read_text("/proc/sys/kernel/osrelease")),
        "os": _os_name(ctx),
        "cpuModel": _cpu_model(ctx),
        "hostCpus": cpus if type(cpus) is int and cpus >= 1 else None,
        "hostMemoryMB": _mem_total_mb(ctx),
        "hostTimezone": _clean_line(ctx.files.read_text("/etc/timezone")),
    }


def status(ctx, info):
    """给 status 命令的现场：这一套自己的 machine-id（没单独设置过是 None，那时它读到的就是主机的）、主机的 machine-id，
    和主机层面的几项特征。只在详情里给管理员看；不进 state.json、日志，列表里也没有。"""
    return {
        "machineId": _read_machine_id(ctx, _paths(info)["machine-id"]),
        "hostMachineId": _read_machine_id(ctx, "/etc/machine-id"),
        "facts": facts(ctx),
    }


# ---------------------------------------------------------------- 命令

def _guard(ctx, ws_id):
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] not in _ALLOWED_STATES:
        raise CtlError(errors.PRECONDITION, "状态", "运行中要先停止，再改环境特征")
    return rec


def set_identity(cmd, ctx):
    ws_id = cmd.ws_id
    rec = _guard(ctx, ws_id)
    request = parse_request(ctx.read_request(config.IDENTITY_MAX_REQUEST_BYTES))
    info = derive_for(ctx, ws_id)
    paths = _paths(info)

    values = current(rec)
    values.update({key: request[key] for key in ("timezone", "locale", "screen") if key in request})
    if "timezone" in request:
        _check_timezone(ctx, values["timezone"])
    if "locale" in request:
        _check_locale(ctx, values["locale"])

    stored = rec.get("identity")
    machine_set = bool(stored and stored["machineIdSet"])

    with ctx.store.id_lock(ws_id):
        machine_id = None
        if "machineId" in request:
            machine_id = _choose_machine_id(ctx, ws_id, request["machineId"])
            machine_set = True
        before = {name: ctx.files.read_text(paths[name]) for name in FILES}
        try:
            ctx.files.ensure_dir(config.IDENTITY_DIR, 0o700)
            ctx.files.ensure_dir(info["identityDir"], 0o700)
            if machine_id is not None:
                ctx.files.write_plain(paths["machine-id"], machine_id + "\n", MODES["machine-id"])
            ctx.files.write_plain(paths["env"], env_text(values), MODES["env"])
            ctx.store.set_identity(ws_id, {
                "timezone": values["timezone"], "locale": values["locale"],
                "screen": values["screen"], "machineIdSet": machine_set,
            })
        except (OSError, CtlError) as exc:
            _restore(ctx, paths, before)
            if isinstance(exc, CtlError):
                raise
            raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
    return {"id": ws_id, "identity": summary(ctx.store.get(ws_id))}


def _restore(ctx, paths, before):
    """写到一半失败：把本次动过的文件恢复成原样（原来没有的删掉），不留半截。"""
    for name in FILES:
        try:
            if before[name] is None:
                ctx.files.remove_plain(paths[name])
            else:
                ctx.files.write_plain(paths[name], before[name], MODES[name])
        except OSError:
            pass
    if all(text is None for text in before.values()):
        try:
            ctx.files.remove_dir(paths["env"].rsplit("/", 1)[0])
        except OSError:
            pass


def clear_identity(cmd, ctx):
    ws_id = cmd.ws_id
    _guard(ctx, ws_id)
    info = derive_for(ctx, ws_id)
    with ctx.store.id_lock(ws_id):
        try:
            remove_files(ctx, info)
        except OSError:
            raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
        ctx.store.set_identity(ws_id)
    return {"id": ws_id, "identity": summary(ctx.store.get(ws_id))}
