"""拆除不留东西（2026-11-20，管理员：拆除时要将文件拆除干净，不要有残留文件）。

destroy 原来按「这一版知道的单元名」一个个删。老版本建过、这一版不再认识的单元（以及没开通道时的
orcalink、orcapair、xferkey 单元），还有 systemctl enable 留下的链接，都可能留下来；同一个编号重建时，
新的这一套会和它们同名。这里补三件事：

- sweep_units：systemd 目录里名字属于这一套（wsNN 本身，或 wsNN 后面紧跟 - . @）的、带本系统标记的单元文件、
  drop-in 目录里带标记的文件、*.wants / *.requires 里指向它的链接，全部停掉、停用、删掉。不带标记的同名文件不碰，记为残留。
- clean_account：删用户之前杀掉它还在的进程（userdel 遇到在跑的进程会失败）；删用户之后删掉这个用户名、uid 在主机上
  可能留下的东西：linger 标记、crontab、邮件、/run/user/<uid>、主机 /tmp /var/tmp /dev/shm 顶层属于它的项。
  工作区的单元都是 PrivateTmp、ProtectSystem=strict，正常写不到这些地方；这里是兜底，也防 uid 被下一个用户复用后「继承」。
- leftovers：拆除做完后核对一遍，返回还在的东西（给日志和返回值，页面上提示），不再静默。

uid 小于 1000、是 0、或者等于当前进程自己的 uid 时，一律不杀进程、不删文件（单元测试以普通用户运行时不会误伤自己）。
"""

import os
import re
import shutil
import signal
import stat
import time

from . import config
from .runner import UnmanagedFile

_LINK_DIR_SUFFIXES = (".wants", ".requires")


def own_name(ws_id):
    """名字属于这一套：wsNN 本身，或者 wsNN 后面紧跟 - . @ 的（ws01-acl.timer、ws01.slice、ws01.service.d）。ws01f 不算。"""
    return re.compile(re.escape(ws_id) + r"(?:[-.@][A-Za-z0-9@._-]*)?")


def sweep_units(ctx, ws_id):
    """停掉、停用、删掉 systemd 目录里属于这一套的、本系统生成的单元文件、drop-in 和链接。返回残留（不是本系统的同名文件、删不掉的目录）。"""
    base = config.SYSTEMD_DIR
    pat = own_name(ws_id)
    systemctl = config.BIN["systemctl"]
    names = ctx.files.listdir(base)
    left = []
    managed = []
    for name in names:
        path = base + "/" + name
        if not pat.fullmatch(name) or not ctx.files.is_regular_file(path):
            continue
        if ctx.files.is_managed(path):
            managed.append(name)
        else:
            left.append(path)
    if managed:
        # 尽力而为：老的单元可能早就不在运行、也没 enable 过；退出码不看，下面按文件删，链接单独清
        ctx.runner.run([systemctl, "stop", *managed], timeout=120)
        ctx.runner.run([systemctl, "disable", *managed], timeout=60)
    for name in managed:
        try:
            ctx.files.remove_managed(base + "/" + name)
        except (UnmanagedFile, OSError):
            left.append(base + "/" + name)
    for name in names:
        path = base + "/" + name
        if name.endswith(_LINK_DIR_SUFFIXES) and ctx.files.is_dir_nofollow(path):
            # enable 留下的链接：名字是这一套的、不是普通文件也不是目录的（符号链接），删链接本身
            for entry in ctx.files.listdir(path):
                p = path + "/" + entry
                if pat.fullmatch(entry) and not ctx.files.is_regular_file(p) and not ctx.files.is_dir_nofollow(p):
                    try:
                        ctx.files.remove_plain(p)
                    except OSError:
                        left.append(p)
        elif pat.fullmatch(name) and name.endswith(".d") and ctx.files.is_dir_nofollow(path):
            for entry in ctx.files.listdir(path):
                p = path + "/" + entry
                if ctx.files.is_regular_file(p) and ctx.files.is_managed(p):
                    try:
                        ctx.files.remove_managed(p)
                    except (UnmanagedFile, OSError):
                        pass
            try:
                ctx.files.remove_dir(path)
            except OSError:
                left.append(path)
    return left


# ---------------------------------------------------------------- 用户

def _safe_uid(uid):
    return isinstance(uid, int) and uid >= 1000 and uid != os.getuid()


def user_pids(uid, proc=None):
    """/proc 里真实 uid 是这个数的进程号。"""
    proc = proc or config.PROC_DIR
    out = []
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            with open("%s/%s/status" % (proc, name), encoding="ascii", errors="replace") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        if int(line.split()[1]) == uid:
                            out.append(int(name))
                        break
        except (OSError, ValueError, IndexError):
            continue
    return out


def kill_user(uid, kill=os.kill, pids=user_pids, sleep=time.sleep):
    """杀掉这个 uid 还在的进程（SIGKILL，最多三轮）。返回最后还剩几个。不安全的 uid 什么都不做。"""
    if not _safe_uid(uid):
        return 0
    for _ in range(3):
        found = pids(uid)
        if not found:
            return 0
        for pid in found:
            try:
                kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        sleep(0.5)
    return len(pids(uid))


def _remove_tree_owned(path, uid):
    """path 不跟随符号链接；属主是 uid 才删（目录整棵删，shutil.rmtree 在 Linux 上用目录描述符，不跟随链接）。"""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True
    if st.st_uid != uid:
        return True
    try:
        if stat.S_ISDIR(st.st_mode):
            shutil.rmtree(path)
        else:
            os.unlink(path)
        return True
    except OSError:
        return False


def clean_account(user, uid):
    """删用户之后：这个用户名和 uid 在主机上可能留下的东西。返回删不掉的。"""
    if not _safe_uid(uid):
        return []
    left = []
    candidates = ["%s/%s" % (config.LINGER_DIR, user), "%s/%s" % (config.CRONTAB_DIR, user), "%s/%d" % (config.RUN_USER_DIR, uid)]
    candidates += ["%s/%s" % (d, user) for d in config.MAIL_DIRS]
    for path in candidates:
        if not _remove_tree_owned(path, uid) or (os.path.lexists(path) and _owner(path) == uid):
            left.append(path)
    for top in config.HOST_TMP_DIRS:
        try:
            names = os.listdir(top)
        except OSError:
            continue
        for name in names:
            path = top + "/" + name
            if _owner(path) == uid and not _remove_tree_owned(path, uid):
                left.append(path)
    return left


def _owner(path):
    try:
        return os.lstat(path).st_uid
    except OSError:
        return None


# ---------------------------------------------------------------- 核对

def leftovers(ctx, info, account_deleted):
    """拆除做完后还在的东西。account_deleted=False（保留家目录）时，用户和家目录不算残留。"""
    ws_id = info["id"]
    pat = own_name(ws_id)
    found = []
    for name in ctx.files.listdir(config.SYSTEMD_DIR):
        if pat.fullmatch(name):
            found.append(config.SYSTEMD_DIR + "/" + name)
    for path in (info["scriptDir"], info["egressConf"], info["egressRules"], info["identityDir"], info["sshDir"], info["rdpDir"],
                 config.WXBRIDGE_CTL_DIR + "/" + ws_id, config.NETNS_DIR + "/" + info["netns"]):
        if ctx.files.exists(path) or ctx.files.is_dir_nofollow(path):
            found.append(path)
    users = [info["filesUser"]]
    if account_deleted:
        users.append(info["user"])
        if ctx.files.is_dir_nofollow(info["home"]):
            found.append(info["home"])
    if ctx.files.is_dir_nofollow(info["filesHome"]):
        found.append(info["filesHome"])
    for user in users:
        if ctx.runner.run([config.BIN["getent"], "passwd", user], timeout=15).returncode == 0:
            found.append("用户 " + user)
    return found
