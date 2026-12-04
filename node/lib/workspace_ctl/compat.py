"""和别的防火墙表共存：别的表在转发钩子上「默认丢弃」时，放行我们工作区的网卡（veth-ws*）。

为什么要这个：nftables 里同一个钩子上可以有好几张表的基础链，**任何一张判了丢弃，包就被丢**，别的表放行不能覆盖。
我们自己的 wsiso 转发链是放行的，但服务器上如果还有别的程序（例如另一套 Orca 环境的 orca_isolation）在 forward 钩子上
`policy drop`、只放行它自己的网卡，我们工作区转发出去的包就会落在它最后的丢弃上：工作区的网络起得来、地址路由都对，
就是出不了网（真机上「网络」一步失败，工作区里 ping 公网 100% 丢包，对方那条链的丢弃计数和 ping 的包数对得上）。

做法：只在运行时，往那条链的**最前面**插两条规则，只匹配我们的网卡 veth-ws*：出去的放行，回来的已建立连接放行。
- 带固定的注释（workspace-mgr-compat-out / -back）：重复执行不会重复加，拆除时只删带注释的。
- 不动对方原有的规则，不改它的文件；它重新加载自己的表，规则就没了，下次启动工作区（或网络单元）时会重新加上。
- 我们自己 wsiso 里「不能访问私网、工作区之间不能互访」等限制仍然有效：这两条只是让对方的默认丢弃不再丢我们的包。
- 只处理「基础链、类型 filter、钩子 forward、默认策略 drop、不是我们自己的表」；别的情况（比如对方在链里写了针对我们的丢弃规则）
  不处理，出网仍然不通时「网络」一步的错误信息会说明有别的表在转发钩子上默认丢弃。
- iptables 管的 FORWARD 链（Docker、ufw 常见：`-P FORWARD DROP`）用 iptables 自己来加，不用 nft 往里插：iptables-nft 看不懂 nft 原生规则，
  传统（legacy）的 iptables 则根本不在 nft 里。用同样的注释，`iptables -C` 判断有没有，`iptables -D` 删。
- 对方重新加载自己的表，规则就没了，所以另有一个定时器（ws-fw-compat.timer）每 30 秒执行一次 `workspace-ctl fw-compat`，
  有工作区时补上缺的，没有工作区时撤掉。
"""

import json
import re

from . import config

STEP = "网络"
IFACE = "veth-ws*"
OUT_COMMENT = "workspace-mgr-compat-out"
BACK_COMMENT = "workspace-mgr-compat-back"
OWN_TABLES = frozenset(("wsiso",))
# iptables 管的链：用 iptables 处理，不用 nft（见模块说明）
IPT_CHAIN = ("ip", "filter", "FORWARD")
IPT_IFACE = "veth-ws+"
_IPT_RULES = (
    (BACK_COMMENT, ("-o", IPT_IFACE, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED")),
    (OUT_COMMENT, ("-i", IPT_IFACE)),
)

# (注释, nft 规则表达式)：先插「回来的」再插「出去的」，最后「出去的」在最前面，顺序不影响结果
_WANTED = (
    (BACK_COMMENT, ("oifname", IFACE, "ct", "state", "established,related", "accept")),
    (OUT_COMMENT, ("iifname", IFACE, "accept")),
)


def _items(ctx):
    """nft 当前的全部规则（JSON）。读不出来返回 None：这是尽力而为的兼容，不能因此让启动失败。"""
    res = ctx.runner.run([config.BIN["nft"], "-j", "list", "ruleset"], timeout=30)
    if res.returncode != 0:
        return None
    try:
        data = json.loads(res.stdout)
    except ValueError:
        return None
    items = data.get("nftables") if isinstance(data, dict) else None
    return items if isinstance(items, list) else None


def foreign_chains(ctx):
    """别的表里、会丢掉我们转发包的链：forward 钩子上默认 drop 的 filter 基础链。每项带上这条链里我们已经加的规则。"""
    items = _items(ctx)
    if items is None:
        return []
    chains = []
    for item in items:
        chain = item.get("chain") if isinstance(item, dict) else None
        if not isinstance(chain, dict):
            continue
        if chain.get("hook") != "forward" or chain.get("policy") != "drop" or chain.get("type") != "filter":
            continue
        if chain.get("table") in OWN_TABLES:
            continue
        if (chain.get("family"), chain.get("table"), chain.get("name")) == IPT_CHAIN:
            continue
        chains.append({
            "family": chain.get("family"), "table": chain.get("table"), "chain": chain.get("name"), "ours": {},
        })
    for item in items:
        rule = item.get("rule") if isinstance(item, dict) else None
        if not isinstance(rule, dict) or rule.get("comment") not in (OUT_COMMENT, BACK_COMMENT):
            continue
        for chain in chains:
            if (rule.get("family"), rule.get("table"), rule.get("chain")) == (chain["family"], chain["table"], chain["chain"]):
                chain["ours"].setdefault(rule["comment"], []).append(rule.get("handle"))
    chains.extend(_iptables_chains(ctx))
    for chain in chains:
        chain["handled"] = all(comment in chain["ours"] for comment, _expr in _WANTED)
    return chains


def _ipt_rule(action, comment, expr):
    return [config.BIN["iptables"], "-w", "5", action, "FORWARD", *expr, "-m", "comment", "--comment", comment, "-j", "ACCEPT"]


def _iptables_chains(ctx):
    """iptables 的 FORWARD 链默认丢弃（Docker、ufw）：返回 0 或 1 项。iptables 不可用或读不出来就当没有。"""
    res = ctx.runner.run([config.BIN["iptables"], "-w", "5", "-S", "FORWARD"], timeout=30)
    first = (res.stdout.splitlines() or [""])[0].strip()
    if res.returncode != 0 or first != "-P FORWARD DROP":
        return []
    chain = {"family": IPT_CHAIN[0], "table": IPT_CHAIN[1], "chain": IPT_CHAIN[2], "via": "iptables", "ours": {}}
    for comment, expr in _IPT_RULES:
        if ctx.runner.run(_ipt_rule("-C", comment, expr), timeout=30).returncode == 0:
            chain["ours"][comment] = [0]
    return [chain]


def _safe(chain):
    """名字只允许出现在 nft 命令里的字符：来自 nft 自己的输出，仍然先检查，不拼出奇怪的命令。"""
    return all(isinstance(chain[k], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", chain[k]) for k in ("family", "table", "chain"))


def apply(ctx):
    """给每条会丢我们包的链补上缺的规则。返回 [{table, chain, added}]；失败只是没加上，不抛错。"""
    done = []
    for chain in foreign_chains(ctx):
        if not _safe(chain):
            continue
        added = 0
        if chain.get("via") == "iptables":
            wanted = [(comment, _ipt_rule("-I", comment, expr)) for comment, expr in _IPT_RULES]
        else:
            wanted = [
                (comment, [config.BIN["nft"], "insert", "rule", chain["family"], chain["table"], chain["chain"], *expr, "comment", comment])
                for comment, expr in _WANTED
            ]
        for comment, argv in wanted:
            if comment in chain["ours"]:
                continue
            if ctx.runner.run(argv, timeout=30).returncode == 0:
                added += 1
        done.append({"table": chain["table"], "chain": chain["chain"], "added": added})
    return done


def remove(ctx):
    """删掉我们加的规则（只删带我们注释的）。返回删掉几条；失败只是没删掉，不抛错。"""
    removed = 0
    for chain in foreign_chains(ctx):
        if not _safe(chain):
            continue
        if chain.get("via") == "iptables":
            for comment, expr in _IPT_RULES:
                # 同一条规则可能被加过不止一次（手工、重复安装），删到没有为止，最多 5 次
                for _ in range(5):
                    if ctx.runner.run(_ipt_rule("-D", comment, expr), timeout=30).returncode != 0:
                        break
                    removed += 1
            continue
        for handles in chain["ours"].values():
            for handle in handles:
                if type(handle) is not int:
                    continue
                res = ctx.runner.run(
                    [config.BIN["nft"], "delete", "rule", chain["family"], chain["table"], chain["chain"], "handle", str(handle)],
                    timeout=30,
                )
                if res.returncode == 0:
                    removed += 1
    return removed


def diagnosis(ctx):
    """「网络」一步出网不通时给管理员的说明：有没有别的表在转发钩子上默认丢弃。没有就返回 None（原因在别处）。"""
    chains = [c for c in foreign_chains(ctx) if _safe(c)]
    if not chains:
        return None
    names = "、".join("%s 的 %s 链" % (c["table"], c["chain"]) for c in chains[:3])
    if all(c["handled"] for c in chains):
        return "出网不通。别的防火墙表（%s）在转发钩子上默认丢弃，已经为这一套加了放行规则但仍然不通，请检查那张表里更靠前的规则。" % names
    return "出网不通。别的防火墙表（%s）在转发钩子上默认丢弃，没有放行这一套的网卡，自动放行也没有成功。" % names


def run(cmd, ctx):
    """workspace-ctl fw-compat：由 root 调用（网络单元启动时、定时器每 30 秒一次、手工排查时）。

    还有没拆除的工作区就补上缺的规则；一个都没有了就撤掉，不给别人的链留东西。
    顺带把 Orca 通道（设计 25）的规则按记录对账：重启、重载 wsiso 表之后规则没了，靠这里补回；记录里关了的，链里残留的删掉。"""
    from . import egress, orcalink
    # 代理出口的断网保护：规则不在、是旧版、钉的不是现在的代理，就补上（升级后半分钟内连运行中的套也换上新规则）
    guarded = egress.reassert(ctx)
    link = orcalink.reconcile(ctx)
    scripts = _refresh_net_scripts(ctx)
    control = _refresh_comm_control(ctx)
    limits = _refresh_compute_limits(ctx)
    units = _refresh_compute_units(ctx)
    _record_compute_seen(ctx)  # 例行的记录，不写进输出（在线的套每分钟一次，写进去日志里全是它）
    if all(rec["state"] == "destroyed" for rec in ctx.store.records().values()):
        out = {"chains": [], "foreign": 0, "removed": remove(ctx), "added": 0}
    else:
        chains = apply(ctx)
        out = {"chains": chains, "foreign": len(chains), "removed": 0, "added": sum(c["added"] for c in chains)}
    # 没有通道、也没做什么时不加这一项：输出和没有 Orca 通道之前一样
    if link["wanted"] or link["added"] or link["removed"] or not link["ok"]:
        out["orcalink"] = link
    if scripts:
        out["netScripts"] = scripts
    if control:
        out["commControl"] = control
    if guarded:
        out["egressGuard"] = guarded
    if limits:
        out["computeLimits"] = limits
    if units:
        out["computeUnits"] = units
    return out


def _refresh_compute_units(ctx):
    """带算力站的服务器：装算力站之前建的套，主单元和装环境的单元换成现在的模板（compute.refresh_units），
    下次重启那一套就挡住算力站的钥匙和策略文件。尽力而为。返回改了几个文件。"""
    from . import compute
    from .errors import CtlError
    try:
        return compute.refresh_units(ctx)
    except (CtlError, OSError):
        return 0


def _record_compute_seen(ctx):
    """本地算力站：问在线的网关，记下这一套「上次在线」和最近一次传输（compute.record_seen，离线 N 天靠它）。尽力而为。"""
    from . import compute
    from .errors import CtlError
    try:
        return compute.record_seen(ctx)
    except (CtlError, OSError):
        return 0


def _refresh_compute_limits(ctx):
    """本地算力站（设计 29 第九节·3）：重装改了 COMPUTE= 以后，每一套策略文件里的服务器上限跟着换，设置超过的部分一并降下来；
    在线的网关 5 秒内按新上限把关，所以降档半分钟内生效。尽力而为：写不了的这次跳过。返回改了几套。"""
    from . import compute
    from .errors import CtlError
    try:
        return compute.refresh_server_limits(ctx)
    except (CtlError, OSError):
        return 0


def _refresh_comm_control(ctx):
    """通讯区控制目录里给微信桥的名单按现在装的功能重写（role.refresh_contacts，设计 28）：重装时关了私聊或群聊，
    运行中的通讯区半分钟内就跟上，不用重启。尽力而为：写不了的跳过。返回改了几个。"""
    from . import role
    changed = 0
    for ws_id, rec in sorted(ctx.store.records().items()):
        if rec["state"] == "destroyed":
            continue
        try:
            changed += 1 if role.refresh_contacts(ctx, ws_id, rec) else 0
        except OSError:
            continue
    return changed


def _refresh_net_scripts(ctx):
    """没拆除的套，网络脚本按现在的模板重写（render.refresh_net_scripts）：升级后 30 秒内，连还在运行的套也换上，
    下次重启主机就不会再撞名。尽力而为：写不了的跳过，不影响防火墙对账。返回改了几个文件。"""
    from . import render
    from .errors import CtlError
    from .runner import UnmanagedFile
    changed = 0
    for ws_id, rec in sorted(ctx.store.records().items()):
        if rec["state"] == "destroyed":
            continue
        try:
            changed += render.refresh_net_scripts(ctx, ws_id, rec)
        except (CtlError, UnmanagedFile, OSError):
            continue
    return changed
