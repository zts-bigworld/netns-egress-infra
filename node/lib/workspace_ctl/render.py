"""把 deploy/templates 里的占位符换成这一套的编号、网段、端口和资源（CPU 核数、内存）。

渲染结果里不允许留下 wsNN、PORT、RDPEXT、10.200.N.、CPUQUOTA、MEMHIGH、MEMMAX、TASKSMAX。
NOVNCEXT 是主机侧的 noVNC 端口（config.NOVNC_PORT_BASE + 编号 - 1）。
NOVNCLOCALE 是 noVNC 单元里「界面语言」那一行（rdp.novnc_locale_line 决定，没给就是一行说明性的注释）。
NOVNCCURSOR 是「光标」那一行（rdp.novnc_cursor_line 决定，没给也是一行说明性的注释）。
RDPEXT 是主机侧的 RDP 端口，由编号算出来（config.RDP_PORT_BASE + 编号 - 1）。占位符特意不叫 RDPPORT：
下面 replace("PORT", ...) 会把它里面的 PORT 当成工作区端口换掉。
单元文件的第一行、脚本的第二行是 managed-by 标记。
WSUSER、WSHOME 是这一套的 Linux 用户名和家目录（2026-11-20 起可以自己指定，没指定就是编号、/home/编号）。
模板里有它们时调用方必须给 user（记录里的 user）：没给就报错，免得悄悄按编号渲染、单元以一个不存在的用户运行。
"""

import os

from . import config, errors, resources
from .errors import CtlError
from .state import derive

# 「没给」和「给了 None（就是编号）」要分开：模板里用到用户名时，调用方必须明说
NO_USER = object()
_LEFTOVERS = ("WSUSER", "WSHOME", "wsNN", "PORT", "RDPEXT", "NOVNCEXT", "NOVNCLOCALE", "NOVNCCURSOR", "10.200.N.", "CPUQUOTA", "MEMHIGH", "MEMMAX", "MEMFILES", "TASKSMAX")
_NO_NOVNC_LOCALE = "# 界面语言：用 noVNC 软件包自带的"
_NO_NOVNC_CURSOR = "# 光标：用 noVNC 软件包自带的"


def _load(template_dir, name):
    path = os.path.join(template_dir, name)
    if os.path.islink(path) or not os.path.isfile(path):
        raise CtlError(errors.STEP_FAILED, "渲染", "模板不存在")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        raise CtlError(errors.STEP_FAILED, "渲染", "模板不存在")


def render_text(template, ws_id, port, cpus=None, memory_mb=None, novnc_locale=None, novnc_cursor=None, user=NO_USER):
    if user is NO_USER:
        if "WSUSER" in template or "WSHOME" in template:
            raise CtlError(errors.STEP_FAILED, "渲染", "模板渲染结果含有未替换的占位符")
        user = None
    info = derive(ws_id, user)
    if type(port) is not int or not (config.PORT_MIN <= port <= config.PORT_MAX):
        raise CtlError(errors.STEP_FAILED, "渲染", "模板渲染结果含有未替换的占位符")
    cpus = config.DEFAULT_CPUS if cpus is None else cpus
    memory_mb = config.DEFAULT_MEMORY_MB if memory_mb is None else memory_mb
    if type(cpus) is not int or type(memory_mb) is not int or cpus < 1 or memory_mb < 1:
        raise CtlError(errors.STEP_FAILED, "渲染", "资源参数不合法")
    values = resources.unit_values(cpus, memory_mb)
    # 先换用户名和家目录：WSUSER、WSHOME 里没有 wsNN，换完以后剩下的 wsNN 都是编号
    text = template.replace("WSHOME", info["home"]).replace("WSUSER", info["user"])
    text = text.replace("wsNN", ws_id)
    text = text.replace("RDPEXT", str(info["rdpPort"]))
    text = text.replace("NOVNCEXT", str(info["novncPort"]))
    text = text.replace("PORT", str(port))
    text = text.replace("10.200.N.", "10.200.%d." % info["octet"])
    for token, value in values.items():
        text = text.replace(token, value)
    # 最后换：这一行的内容由 ctl 自己给（固定的路径），必须是单独一行
    locale_line = _NO_NOVNC_LOCALE if novnc_locale is None else novnc_locale
    if "\n" in locale_line or "\r" in locale_line:
        raise CtlError(errors.STEP_FAILED, "渲染", "模板渲染结果含有未替换的占位符")
    text = text.replace("NOVNCLOCALE", locale_line)
    cursor_line = _NO_NOVNC_CURSOR if novnc_cursor is None else novnc_cursor
    if "\n" in cursor_line or "\r" in cursor_line:
        raise CtlError(errors.STEP_FAILED, "渲染", "模板渲染结果含有未替换的占位符")
    text = text.replace("NOVNCCURSOR", cursor_line)
    if any(token in text for token in _LEFTOVERS):
        raise CtlError(errors.STEP_FAILED, "渲染", "模板渲染结果含有未替换的占位符")
    head = [line.strip() for line in text.splitlines()[:5]]
    if config.MANAGED_MARKER not in head:
        raise CtlError(errors.STEP_FAILED, "渲染", "模板渲染结果含有未替换的占位符")
    if not text.endswith("\n"):
        text += "\n"
    return text


def render_template(template_dir, name, ws_id, port, cpus=None, memory_mb=None, novnc_locale=None, novnc_cursor=None, user=NO_USER):
    """渲染单个模板（文件通道的单元和 sshd 配置要在已有的套上补写，不走 render_all）。"""
    return render_text(_load(template_dir, name), ws_id, port, cpus, memory_mb, novnc_locale, novnc_cursor, user=user)


def render_all(template_dir, ws_id, port, cpus=None, memory_mb=None, user=NO_USER):
    """返回 (目标相对名, 正文, 权限)。脚本放进 scriptDir，单元放进 systemd 目录。

    cpus、memory_mb 没给就是默认值（原来写死的数），所以老调用方的结果不变。
    """
    info = derive(ws_id)
    rendered = []
    mapping = (
        ("net-up.sh", os.path.join(info["scriptDir"], "net-up.sh"), 0o750),
        ("net-down.sh", os.path.join(info["scriptDir"], "net-down.sh"), 0o750),
        ("wsNN-net.service", os.path.join(config.SYSTEMD_DIR, info["units"][0]), 0o644),
        ("wsNN.service", os.path.join(config.SYSTEMD_DIR, info["units"][1]), 0o644),
        ("wsNN-proxy.service", os.path.join(config.SYSTEMD_DIR, info["units"][2]), 0o644),
        ("wsNN.slice", os.path.join(config.SYSTEMD_DIR, info["slice"]), 0o644),
        ("wsNN-setup.service", os.path.join(config.SYSTEMD_DIR, info["setupUnit"]), 0o644),
        ("wsNN-desktop.service", os.path.join(config.SYSTEMD_DIR, info["desktopUnit"]), 0o644),
        ("wsNN-xrdp.service", os.path.join(config.SYSTEMD_DIR, info["xrdpUnit"]), 0o644),
        ("wsNN-rdp.service", os.path.join(config.SYSTEMD_DIR, info["rdpUnit"]), 0o644),
        ("wsNN-novnc.service", os.path.join(config.SYSTEMD_DIR, info["novncUnit"]), 0o644),
    )
    for src_name, dest, mode in mapping:
        text = render_text(_load(template_dir, src_name), ws_id, port, cpus, memory_mb, user=user)
        rendered.append((dest, text, mode))
    return rendered


NET_SCRIPTS = ("net-up.sh", "net-down.sh")


def refresh_net_scripts(ctx, ws_id, rec):
    """已经建好的套，网络脚本按现在的模板重写（内容一样就不动）。返回改了几个。

    网络脚本是创建时渲染进 /etc/workspace-mgr/wsNN/ 的，升级不会改它。脚本有了修正（例如开机时几套同时起网络会撞名），
    老套也要换上：启动前（ensure_network）和每 30 秒的 fw-compat 都调这里。脚本还不存在（还没建好）的不写。
    写入是原子替换，正在执行老脚本的 sh 读的是老文件，不受影响。"""
    info = derive(ws_id, rec.get("user"))
    changed = 0
    for name in NET_SCRIPTS:
        dest = os.path.join(info["scriptDir"], name)
        current = ctx.files.read_text(dest)
        if current is None:
            continue
        text = render_text(_load(ctx.template_dir, name), ws_id, rec["port"],
                           resources.cpus_of(rec), resources.memory_of(rec), user=rec.get("user"))
        if current != text:
            ctx.files.write_managed(dest, text, 0o750)
            changed += 1
    return changed
