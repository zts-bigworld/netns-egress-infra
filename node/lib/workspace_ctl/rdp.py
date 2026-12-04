"""远程桌面的材料（隔离收紧 3，NFR-01(f)，设计 docs/02-设计/10-桌面与智能体设计.md 第五节 b）。

xrdp 不再以 wsNN 运行，拆到 wsNN-xrdp.service（DynamicUser）。它要的证书、私钥、配置由 root 放在
/etc/workspace-mgr/rdp/wsNN/（目录 0700 root，文件 0600 root），经 LoadCredential 只读交给那个单元，工作区读不到也改不了。

ensure() 在每次起桌面之前做，可以重复执行：
- 证书和私钥没有就用 openssl 生成（CN 固定为 workspace，不带别的信息）；已有的不动，mstsc 不会每次都提示；
- xrdp.ini 和四个桌面单元（desktop、xrdp、rdp 转发、noVNC）按当前模板渲染，和磁盘上不一样才写，写了就 daemon-reload。
  所以已有的工作区升级之后，停止再启动一次就换成新的结构（和文件通道 files.start 的做法一样）。
root 不碰工作区的家目录：家目录里旧的 ~/.xrdp 由 ws-desktop.sh 以 wsNN 自己删。
"""

import os
import re

from . import config, errors, render, resources
from .errors import CtlError
from .runner import UnmanagedFile
from .state import derive, derive_for

STEP = "桌面服务"
_UNITS = (
    ("wsNN-desktop.service", "desktopUnit"),
    ("wsNN-xrdp.service", "xrdpUnit"),
    ("wsNN-rdp.service", "rdpUnit"),
)
_NOVNC_UNIT = ("wsNN-novnc.service", "novncUnit")


def novnc_ready(ctx):
    """noVNC 的转发程序和网页都装了（软件包 websockify、novnc）。没装就不写、不起 noVNC 的单元，桌面和 RDP 不受影响。"""
    return bool(ctx.files.exists(config.NOVNC_BIN) and ctx.files.exists(config.NOVNC_PAGE))


def novnc_locale_line(ctx):
    """noVNC 单元里「界面语言」那一行：要用安装包带的简体翻译盖住软件包里的 zh.json 才返回 BindReadOnlyPaths=…，否则返回 None。
    盖的条件（三个都要满足）：我们的翻译文件在（是 root 的普通文件，不是符号链接）；软件包里有 zh.json（目标不存在 systemd 会在
    系统目录里造出一个空文件）；软件包没有自带 zh_CN.json（有就说明是新版，自带简体）。"""
    if (ctx.files.is_regular_file(config.NOVNC_LOCALE_SRC)
            and ctx.files.exists(config.NOVNC_LOCALE_ZH)
            and not ctx.files.exists(config.NOVNC_LOCALE_ZH_CN)):
        # 源路径前的 - ：以后翻译文件不在了，systemd 只是忽略这一条，不会让 noVNC 单元起不来（附加功能不能拖垮桌面）
        return "BindReadOnlyPaths=-%s:%s" % (config.NOVNC_LOCALE_SRC, config.NOVNC_LOCALE_ZH)
    return None


# noVNC 1.0.0 的 rfb.js 里，请求光标编码的条件是
#     if (supportsCursorURIs() &&
#         !isTouchDevice && this._fb_depth == 24) {
# 去掉中间那个 !isTouchDevice。新版（1.3 起）条件里已经没有它，匹配不到就不改。
_CURSOR_GATE = re.compile(r"(supportsCursorURIs(?:\(\))?\s*&&)\s*!isTouchDevice\s*&&")
_CURSOR_HEADER = (
    "/*\n"
    + config.MANAGED_MARKER + "\n"
    "由 workspace-ctl 按系统软件包的 core/rfb.js 生成，不要手改：去掉「浏览器报告带触摸就不请求光标编码」的判断。\n"
    "原因和做法见设计 22 第十二节。软件包升级后，下一次启动桌面时重新生成。\n"
    "*/\n"
)


def novnc_cursor_patch(text):
    """返回去掉「带触摸就不请求光标编码」这个判断的 rfb.js；不认识就返回 None（没读到、新版已经没有、写法变了）。
    只在这个判断正好出现一次时才改，别的内容一个字不动。"""
    if text is None:
        return None
    patched, count = _CURSOR_GATE.subn(r"\1", text)
    if count != 1:
        return None
    return _CURSOR_HEADER + patched


def novnc_cursor_line(ctx):
    """noVNC 单元里「光标」那一行：软件包的 rfb.js 是 1.0.0 的写法，就生成去掉触摸判断的一份放在 root 专用目录，
    返回把它盖到软件包 rfb.js 上的 BindReadOnlyPaths=…；否则（新版、没装、写不了）返回 None。
    这是附加功能：任何一步出错都只是不盖，不能让桌面起不来。以前生成的文件在不需要时清掉，免得留着一份陈旧的。"""
    src = config.NOVNC_RFB
    patched = novnc_cursor_patch(ctx.files.read_text(src)) if ctx.files.is_regular_file(src) else None
    try:
        if patched is None:
            ctx.files.remove_managed(config.NOVNC_RFB_PATCHED)
            return None
        ctx.files.ensure_dir(config.NOVNC_PATCH_DIR, 0o755)
        if ctx.files.read_text(config.NOVNC_RFB_PATCHED) != patched:
            ctx.files.write_managed(config.NOVNC_RFB_PATCHED, patched, 0o644)
    except (OSError, UnmanagedFile):
        return None
    return "BindReadOnlyPaths=-%s:%s" % (config.NOVNC_RFB_PATCHED, config.NOVNC_RFB)


def paths(info):
    base = info["rdpDir"]
    return {
        "dir": base,
        "cert": base + "/cert.pem",
        "key": base + "/key.pem",
        "ini": base + "/xrdp.ini",
    }


def _fail():
    raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")


def _write(ctx, path, text, mode):
    try:
        ctx.files.write_managed(path, text, mode)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        _fail()


def _ensure_cert(ctx, p):
    if ctx.files.exists(p["cert"]) and ctx.files.exists(p["key"]):
        return
    res = ctx.runner.run([
        config.BIN["openssl"], "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
        "-subj", "/CN=workspace", "-keyout", p["key"], "-out", p["cert"],
    ], timeout=60)
    if res.returncode != 0:
        _fail()


def ensure(ctx, ws_id, rec):
    """证书、xrdp.ini、四个桌面单元就位。返回这次有没有改单元文件。"""
    info = derive_for(ctx, ws_id)
    p = paths(info)
    try:
        ctx.files.ensure_dir(config.RDP_DIR, 0o700)
        ctx.files.ensure_dir(p["dir"], 0o700)
    except OSError:
        _fail()
    _ensure_cert(ctx, p)
    cpus, memory_mb = resources.cpus_of(rec), resources.memory_of(rec)
    ini = render.render_template(ctx.template_dir, "xrdp.ini", ws_id, rec["port"], cpus, memory_mb, user=rec["user"])
    if ctx.files.read_text(p["ini"]) != ini:
        _write(ctx, p["ini"], ini, 0o600)
    changed = False
    locale_line = novnc_locale_line(ctx)
    cursor_line = novnc_cursor_line(ctx) if novnc_ready(ctx) else None
    for template, key in _UNITS + ((_NOVNC_UNIT,) if novnc_ready(ctx) else ()):
        dest = os.path.join(config.SYSTEMD_DIR, info[key])
        text = render.render_template(ctx.template_dir, template, ws_id, rec["port"], cpus, memory_mb, novnc_locale=locale_line, novnc_cursor=cursor_line,
                                      user=rec["user"])
        if ctx.files.read_text(dest) != text:
            _write(ctx, dest, text, 0o644)
            changed = True
    if changed:
        res = ctx.runner.run([config.BIN["systemctl"], "daemon-reload"], timeout=60)
        if res.returncode != 0:
            _fail()
    return changed


def remove_files(ctx, info):
    """拆除时删掉这一套的证书、私钥、配置和目录。本来就没有不算失败；目录里有别的东西就留着目录。"""
    p = paths(info)
    for name in ("cert", "key"):
        ctx.files.remove_plain(p[name])
    ctx.files.remove_managed(p["ini"])
    try:
        ctx.files.remove_dir(p["dir"])
    except OSError:
        pass
