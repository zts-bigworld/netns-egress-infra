"""整机共享的桌面软件：Xfce、xrdp、TigerVNC 用 apt 装一次，所有工作区只读使用。

Chrome 不装进系统。这里只做一件事：把 Chrome 的 .deb 下载到一个 root 专用、其他人只读的缓存目录，
每套工作区自己（以 wsNN 身份）把它解包到自己的家目录，各有各的一份。

几条规矩（都来自 docs/02-设计/10-桌面与智能体设计.md）：
- 所有外部命令只经 runner，参数是列表、命令是绝对路径；输出不转发。
- 不碰主机的 /etc/apt。Chrome 的源、密钥、列表目录和下载缓存都在 ctl 自己的目录里；
  主机装过 Chrome 时 /etc/apt/sources.list.d 里已经有同一个源，再加一份会让主机的 apt update 报 Signed-By 冲突。
- 全新安装 xrdp 时先 mask 主机的 xrdp 服务再装，包的安装脚本就不会在主机上监听 0.0.0.0:3389。
  xrdp 已经装过时（不管服务是否运行、是否启用）直接跳过：不停、不 mask、不改它，也不因此报错
  （管理员 2026-11-06 要求；那可能是他在用的服务，由他自己决定要不要关）。工作区的 xrdp 在自己的网络命名空间里，
  pid 文件放在私有的 /run/xrdp，不与主机上的冲突。
- 整机共享的软件包：已经装了的一律跳过，只装缺的（apt 只收到缺的包名，所以不会顺手升级、改动已装的包）。
  已装的版本和要求（Xfce 4.16、xrdp 0.9.17、TigerVNC 1.12）不一致时只在 status 里报告，不停下（管理员 2026-11-06 要求）。
"""

import os

from . import config, errors, osinfo
from .errors import CtlError
from .runner import UnmanagedFile

STEP = "整机软件包"
_KEYRING = "google-chrome-keyring.asc"
_APT_UPDATE_TIMEOUT = 300
_APT_INSTALL_TIMEOUT = 1500
_APT_DOWNLOAD_TIMEOUT = 900


def _fail(message):
    raise CtlError(errors.STEP_FAILED, STEP, message)


def _unique(*groups):
    seen, out = set(), []
    for group in groups:
        for name in group:
            if name not in seen:
                seen.add(name)
                out.append(name)
    return out


def apt_packages(version=None):
    """要从 Ubuntu 仓库装的全部包：桌面软件 + Chrome 的运行库。version 是系统版本（24.04 的库名和 22.04 不一样）；没给就是 22.04 的名字。"""
    return _unique(config.HOST_PACKAGES, osinfo.chrome_runtime_packages(version))


def chrome_keyring_path():
    return config.CHROME_APT_DIR + "/" + _KEYRING


def chrome_sources_path():
    return config.CHROME_APT_DIR + "/sources.list"


def chrome_deb_dir():
    return config.CHROME_APT_DIR + "/cache/archives"


def chrome_apt_dirs():
    """apt 自己不会建 Dir::State / Dir::Cache 的上层目录：lists/partial 和 archives/partial 不存在它就报
    「List directory … is missing」「Archives directory … is missing」（真机 2026-11-06 的「Chrome 下载失败」）。
    所以这里按从外到内的顺序，一层一层建好。"""
    root = config.CHROME_APT_DIR
    return [
        root + "/state", root + "/state/lists", root + "/state/lists/partial",
        root + "/cache", root + "/cache/archives", root + "/cache/archives/partial",
    ]


def _installed(ctx, names):
    """已安装（状态 ii）的包 → 版本。dpkg-query 有不认识的包时退出码是 1，但已知的包照样在标准输出里。"""
    res = ctx.runner.run([
        config.BIN["dpkg-query"], "-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n", *names,
    ], timeout=60)
    found = {}
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[2].strip().startswith("ii"):
            found[parts[0]] = parts[1]
    return found


def _version_problems(found, version=None):
    """版本前缀不对的包。没装的不算（那是 missing）。"""
    return [
        name for name, prefix in osinfo.host_package_versions(version).items()
        if name in found and not found[name].startswith(prefix)
    ]


def chrome_deb_ready(ctx):
    names = ctx.files.listdir(chrome_deb_dir())
    return any(n.startswith(config.CHROME_PACKAGE + "_") and n.endswith("_amd64.deb") for n in names)


def status(ctx):
    """只读检查，不改任何东西。host-status 和 host-packages 都用它。"""
    version = osinfo.os_version(ctx.files)
    packages = apt_packages(version)
    found = _installed(ctx, packages)
    missing = [name for name in packages if name not in found]
    return {
        "packagesMissing": missing,
        "versionProblems": _version_problems(found, version),
        "chromeDeb": chrome_deb_ready(ctx),
        # 版本不对只报告（versionProblems），不影响 ready：已装的一律跳过。
        "ready": not missing and chrome_deb_ready(ctx),
    }


def _apt_env(*argv):
    # 不能问问题；needrestart 不能重启任何服务（X-06：不重启 sshd、logind、dbus）。
    return [
        config.BIN["env"], "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1", "NEEDRESTART_MODE=l",
        config.BIN["apt-get"], "-o", "DPkg::Lock::Timeout=%d" % config.APT_LOCK_TIMEOUT, *argv,
    ]


def _install_system_packages(ctx, names):
    # 退出码不检查：主机上某个无关的源不可用时 update 会返回非 0，装包照样可能成功；最终以 dpkg 的状态为准。
    ctx.runner.run(_apt_env("update"), timeout=_APT_UPDATE_TIMEOUT)
    res = ctx.runner.run(_apt_env(
        "-y", "--no-install-recommends",
        "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
        "install", *names,
    ), timeout=_APT_INSTALL_TIMEOUT)
    found = _installed(ctx, names)
    if res.returncode != 0 or [n for n in names if n not in found]:
        _fail("桌面软件包安装失败")


def _chrome_apt_options():
    root = config.CHROME_APT_DIR
    return [
        "-o", "Dir::State=" + root + "/state",
        "-o", "Dir::Cache=" + root + "/cache",
        "-o", "Dir::Etc::sourcelist=" + chrome_sources_path(),
        "-o", "Dir::Etc::sourceparts=-",
        "-o", "APT::Get::List-Cleanup=0",
    ]


def _read_template(ctx, name):
    path = os.path.join(ctx.template_dir, name)
    if os.path.islink(path) or not os.path.isfile(path):
        _fail("模板不存在")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        _fail("模板不存在")


def _prepare_chrome_apt(ctx):
    try:
        ctx.files.ensure_dir(os.path.dirname(config.CHROME_APT_DIR), 0o755)
        ctx.files.ensure_dir(config.CHROME_APT_DIR, 0o755)
        for path in chrome_apt_dirs():
            ctx.files.ensure_dir(path, 0o755)
        ctx.files.write_managed(chrome_keyring_path(), _read_template(ctx, _KEYRING), 0o644)
        sources = (
            config.MANAGED_MARKER + "\n"
            "deb [arch=amd64 signed-by=%s] %s stable main\n" % (chrome_keyring_path(), config.CHROME_APT_URL)
        )
        ctx.files.write_managed(chrome_sources_path(), sources, 0o644)
    except UnmanagedFile:
        _fail("已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        _fail("Chrome 下载目录不可用")


def _download_chrome(ctx):
    _prepare_chrome_apt(ctx)
    opts = _chrome_apt_options()
    # 签名由 apt 用我们自己的密钥校验：InRelease 验过，Packages 里的 SHA256 再校验 .deb。
    ctx.runner.run(_apt_env(*opts, "update"), timeout=_APT_UPDATE_TIMEOUT)
    # --reinstall：主机上已经装了同版本 Chrome 时，不加它 apt 会什么都不下载，缓存里就没有 .deb。
    # 只下载不安装：Chrome 不装进系统，每套自己解包。
    res = ctx.runner.run(_apt_env(
        *opts, "-y", "--no-install-recommends", "-d", "install", "--reinstall", config.CHROME_PACKAGE,
    ), timeout=_APT_DOWNLOAD_TIMEOUT)
    if res.returncode != 0 or not chrome_deb_ready(ctx):
        _fail("Chrome 下载失败")


def ensure(ctx):
    """缺什么装什么；都齐了什么也不做（NFR-08）。返回装完之后的 status。"""
    before = status(ctx)
    if before["ready"]:
        return before
    xrdp_present = "xrdp" not in before["packagesMissing"]
    if before["packagesMissing"]:
        if not xrdp_present:
            # 先 mask 再装：包的安装脚本启动服务时，这个单元已经是 /dev/null，不会在主机上监听 3389。
            res = ctx.runner.run([config.BIN["systemctl"], "mask", *config.HOST_XRDP_UNITS], timeout=30)
            if res.returncode != 0:
                _fail("无法屏蔽主机的 xrdp 服务")
        _install_system_packages(ctx, before["packagesMissing"])
    if not chrome_deb_ready(ctx):
        _download_chrome(ctx)
    return status(ctx)


def run(cmd, ctx):
    """host-packages 子命令：管理员可以在第一次创建之前主动执行，看得见装了什么。"""
    result = ensure(ctx)
    return {
        "ready": result["ready"],
        "packagesMissing": result["packagesMissing"],
        "chromeDeb": result["chromeDeb"],
    }
