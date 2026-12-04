"""通讯区用的软件：微信 .deb 和 OCR 的 wheel（设计 24 第 3.1、3.2 节）。

版本、文件名、下载地址、SHA256 写死在 config.COMM_SPEC_FILE（随 workspace-ctl 安装，root 所有）。
缓存在 config.COMM_CACHE_DIR：目录 0755、文件 0644、root 所有，工作区只能读（ProtectSystem=strict 下 /var 只读），
通讯区的 setup 单元（以 wsNN 运行）从这里解包微信、离线安装 OCR。

第一次创建通讯区时（provision）下载；已经在缓存里的不再下载。服务器连不上下载地址时，安装面板可以代为上传到
config.COMM_UPLOAD_DIR，这里核对 SHA256 后才移进缓存。下载来的、上传来的，SHA256 对不上一律删掉不用。
腾讯的下载地址不带版本号，文件会变：SHA256 对不上时报「文件和写死的版本不一致」，不会装上别的版本。
"""

import json
import re

from . import config, errors
from .errors import CtlError

STEP = "通讯区软件"
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}", re.ASCII)
_SHA_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_VER_RE = re.compile(r"[0-9]+(\.[0-9]+){1,3}", re.ASCII)


def _bad_spec():
    raise CtlError(errors.STEP_FAILED, STEP, "通讯区软件清单不对（重新安装 workspace-ctl）")


def _item(raw):
    if type(raw) is not dict:
        _bad_spec()
    name, url, sha = raw.get("file"), raw.get("url"), raw.get("sha256")
    if type(name) is not str or not _NAME_RE.fullmatch(name) or name.endswith((".part", ".sha256")):
        _bad_spec()
    if type(url) is not str or not url.startswith("https://") or any(c.isspace() for c in url) or len(url) > 1000:
        _bad_spec()
    if type(sha) is not str or not _SHA_RE.fullmatch(sha):
        _bad_spec()
    return {"file": name, "url": url, "sha256": sha}


def spec(ctx):
    """读出并校验清单。返回 {"wechat": {...,"version"}, "wheels": [...]}。"""
    text = ctx.files.read_text(config.COMM_SPEC_FILE)
    if not text:
        raise CtlError(errors.PRECONDITION, STEP, "没有通讯区软件清单（这台服务器装的 workspace-ctl 不支持通讯区）")
    try:
        raw = json.loads(text)
    except ValueError:
        _bad_spec()
    if type(raw) is not dict or type(raw.get("wechat")) is not dict or type(raw.get("wheels")) is not list:
        _bad_spec()
    wechat = _item(raw["wechat"])
    version = raw["wechat"].get("version")
    if type(version) is not str or not _VER_RE.fullmatch(version) or not wechat["file"].endswith(".deb"):
        _bad_spec()
    wechat["version"] = version
    wheels = [_item(w) for w in raw["wheels"]]
    if not wheels or any(not w["file"].endswith(".whl") for w in wheels):
        _bad_spec()
    names = [wechat["file"]] + [w["file"] for w in wheels]
    if len(set(names)) != len(names):
        _bad_spec()
    return {"wechat": wechat, "wheels": wheels}


def _items(sp):
    return [sp["wechat"]] + sp["wheels"]


def _path(name):
    return config.COMM_CACHE_DIR + "/" + name


def status(ctx):
    """缓存里齐不齐。只看文件在不在（文件只有 root 写得进去，写之前核对过 SHA256）。读不到清单时 ready=False。"""
    try:
        sp = spec(ctx)
    except CtlError as exc:
        return {"ready": False, "missing": [], "wechatVersion": None, "problem": exc.message}
    missing = [it["file"] for it in _items(sp) if not ctx.files.is_regular_file(_path(it["file"]))]
    bridge = ctx.files.is_executable_file(config.WXBRIDGE_DIR + "/wxbridge")
    return {"ready": not missing and bridge, "missing": missing, "wechatVersion": sp["wechat"]["version"],
            "bridgeInstalled": bridge}


def _run(ctx, argv, timeout=60):
    return ctx.runner.run(argv, timeout=timeout)


def _sha256(ctx, path):
    res = _run(ctx, [config.BIN["sha256sum"], "--", path], timeout=300)
    if res.returncode != 0 or not res.stdout:
        return None
    return res.stdout.split()[0]


def _discard(ctx, path):
    _run(ctx, [config.BIN["rm"], "-f", "--", path], timeout=30)


def _place(ctx, part, item):
    """part 已经在缓存目录里：核对 SHA256，对了改成 0644 再改名成正式文件名；不对就删掉。"""
    if _sha256(ctx, part) != item["sha256"]:
        _discard(ctx, part)
        return False
    if _run(ctx, [config.BIN["chmod"], "0644", "--", part]).returncode != 0:
        _discard(ctx, part)
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
    if _run(ctx, [config.BIN["mv"], "-f", "--", part, _path(item["file"])]).returncode != 0:
        _discard(ctx, part)
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
    return True


def _from_upload(ctx, item):
    """安装面板代为上传的文件：先复制进缓存目录（mv 跨文件系统时也是复制），再核对。"""
    src = config.COMM_UPLOAD_DIR + "/" + item["file"]
    if not ctx.files.is_regular_file(src):
        return False
    part = _path(item["file"]) + ".part"
    if _run(ctx, [config.BIN["mv"], "-f", "--", src, part], timeout=300).returncode != 0:
        return False
    return _place(ctx, part, item)


def _download(ctx, item):
    part = _path(item["file"]) + ".part"
    _discard(ctx, part)
    res = _run(ctx, [config.BIN["curl"], "-fsSL", "--retry", "2", "--max-time", str(config.COMM_DOWNLOAD_TIMEOUT),
                     "-o", part, item["url"]], timeout=config.COMM_DOWNLOAD_TIMEOUT + 60)
    if res.returncode != 0:
        _discard(ctx, part)
        return "下载不了"
    if not _place(ctx, part, item):
        return "下载到的文件和写死的版本不一致"
    return None


def ensure(ctx):
    """把缺的补齐。任何一个补不齐就停下，说清是哪个文件。"""
    sp = spec(ctx)
    try:
        ctx.files.ensure_dir(config.COMM_CACHE_DIR, 0o755)
    except OSError:
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
    for item in _items(sp):
        if ctx.files.is_regular_file(_path(item["file"])):
            continue
        if _from_upload(ctx, item):
            continue
        problem = _download(ctx, item)
        if problem:
            raise CtlError(errors.STEP_FAILED, STEP, "%s：%s（可以由安装面板代为上传）" % (problem, item["file"]))
    if not ctx.files.is_executable_file(config.WXBRIDGE_DIR + "/wxbridge"):
        raise CtlError(errors.PRECONDITION, STEP, "没有装微信桥（重新安装 workspace-ctl）")
    return status(ctx)


def run(cmd, ctx):
    """workspace-ctl comm-packages：提前准备好通讯区用的软件（不准备也行，第一次创建通讯区时会自动做）。"""
    return ensure(ctx)
