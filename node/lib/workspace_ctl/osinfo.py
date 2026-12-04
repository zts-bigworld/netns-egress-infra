"""系统版本：支持哪些、不同版本有什么不一样。

Ubuntu 22.04 是我们一直在真机上验证的基线。24.04（x86_64）2026-11-09 起放行，**实验性**：软件包的名字和版本是对照 24.04 的
软件包索引核对过的，但整套安装还没有在 24.04 真机上完整跑过（设计 docs/02-设计/16-Ubuntu-24.04适配.md）。
"""

from . import config


def parse_os_release(text):
    values = {}
    for line in (text or "").splitlines():
        key, sep, val = line.partition("=")
        if sep:
            values[key.strip()] = val.strip().strip('"').strip("'")
    return values


def os_version(files):
    """VERSION_ID（比如 "22.04"）。不是 Ubuntu 或读不到返回 None。"""
    rel = parse_os_release(files.read_text(config.OS_RELEASE))
    return rel.get("VERSION_ID") if rel.get("ID") == config.SUPPORTED_OS_ID else None


def is_experimental(version):
    return version in config.EXPERIMENTAL_OS_VERSIONS


def chrome_runtime_packages(version=None):
    """Chrome 的运行库在这个系统版本上的真实包名。没给版本（或不认识）就是 22.04 的名字。"""
    if version == "24.04":
        return tuple(n + "t64" if n in config.CHROME_T64_RENAMED else n for n in config.CHROME_RUNTIME_PACKAGES)
    return config.CHROME_RUNTIME_PACKAGES


def host_package_versions(version=None):
    return config.HOST_PACKAGE_VERSIONS_BY_OS.get(version, config.HOST_PACKAGE_VERSIONS)
