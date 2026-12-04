"""安装路径和固定参数。程序不从环境变量或命令行读取这些值。"""

import re

LIB_DIR = "/usr/local/lib/workspace-mgr"
ETC_DIR = "/etc/workspace-mgr"
STATE_DIR = "/var/lib/workspace-ctl"
STATE_FILE = STATE_DIR + "/state.json"
ALLOC_LOCK = STATE_DIR + "/alloc.lock"
RUN_DIR = "/run/workspace-ctl"
LOG_FILE = "/var/log/workspace-ctl.log"

FIREWALL_FILE = ETC_DIR + "/ws-firewall.nft"
RESOLV_FILE = ETC_DIR + "/resolv.conf"
LIMITS_FILE = ETC_DIR + "/limits.conf"

# 每套工作区的资源：创建时可以指定，没指定用这两个默认值（就是原来写死在单元模板里的数）。
DEFAULT_CPUS = 2
DEFAULT_MEMORY_MB = 3072
# 一套工作区空闲时 Orca 自己就要约 0.5 GB，再小跑不起来。
MIN_MEMORY_MB = 1024
# 整机留给系统和管理服务的内存（管理服务本身限 512 MB），可在 limits.conf 里用 HOST_RESERVE_MB 调。
HOST_RESERVE_MB = 768
SYSTEMD_DIR = "/etc/systemd/system"
SCRIPT_DIRS = ("/usr/local/sbin", "/usr/local/bin")

# 桌面和 RDP：xrdp 在命名空间内监听 999，主机上每套一个固定的回环端口（按编号算，不需要分配）。
# 999 在 1024 以下：xrdp 的单元（DynamicUser）只有 CAP_NET_BIND_SERVICE 这一项能力，wsNN 没有，
# 所以 xrdp 停下时工作区也抢不到这个端口来冒充它（隔离收紧 3，设计 10 第五节 b）。
# 本机端口不用 3389：Windows 自己的远程桌面服务可能占着它。
RDP_NS_PORT = 999
# xrdp 的证书、私钥、配置：root 专用目录 RDP_DIR/wsNN（0700），经 LoadCredential 只读交给 wsNN-xrdp.service。
RDP_DIR_NAME = "rdp"
RDP_PORT_BASE = 33890
# 浏览器里的远程桌面（noVNC，设计 17）：Xvnc 在命名空间内听 10.200.N.2:5901；主机上每套一个回环端口，
# 由 websockify 同时提供网页和 websocket 转发。端口按编号算（35890 + 编号 - 1），和 6768–6775、33890–33897 都不重叠。
VNC_NS_PORT = 5901
# xrdp 的 libvnc 不直接连上面的 5901。它连命名空间回环上的 xrdp-front，再由 workspace-proxy 转过去。
# 590 在 1024 以下，和 RDP 的 999 一样，只有带着 CAP_NET_BIND_SERVICE 的 xrdp 单元绑得了。
# 地址用 127.0.0.2 而不是 127.0.0.1：xrdp 0.9 见到字符串 127.0.0.1 会先连 ::1，非阻塞时不再试 IPv4。
VNC_FRONT_HOST = "127.0.0.2"
VNC_FRONT_PORT = 590
NOVNC_PORT_BASE = 35890
# noVNC 的转发程序和网页（系统软件包 websockify、novnc 提供）。两个都在才起 noVNC：升级前装好的服务器还没有这两个包，
# 这时桌面和 RDP 照常启动，只是没有浏览器桌面（装包：workspace-ctl host-packages），不能因为一个附加功能让整个桌面起不来。
NOVNC_BIN = "/usr/bin/websockify"
NOVNC_WEB = "/usr/share/novnc"
NOVNC_PAGE = NOVNC_WEB + "/vnc.html"
# 浏览器桌面的界面语言：noVNC 1.0.0（Ubuntu 22.04 的软件包）只有一份叫 zh 的翻译，而且是繁体，浏览器是简体中文也只会得到繁体。
# 所以 noVNC 单元只在自己的挂载空间里，用安装包带的简体翻译盖住这一个文件（systemd 的 BindReadOnlyPaths），系统软件包的文件原样不动。
# 新版 noVNC（1.2 起）自带 zh_CN，那时不盖。
NOVNC_LOCALE_SRC = LIB_DIR + "/novnc/zh_CN.json"
NOVNC_LOCALE_ZH = NOVNC_WEB + "/app/locale/zh.json"
NOVNC_LOCALE_ZH_CN = NOVNC_WEB + "/app/locale/zh_CN.json"
# 浏览器桌面的光标：noVNC 1.0.0 只要浏览器报告「带触摸」（navigator.maxTouchPoints > 0，带触摸屏的 Windows 电脑常见）就不请求光标编码，
# 本地光标也在连上时先被关掉（rfb.js 的 disableLocalCursor）。光标于是成了 Xvnc 画进画面里的，要等一个来回才动：手一动、光标慢半拍，拖动特别「重」。
# mstsc 的光标是 Windows 本地画的，所以轻。noVNC 1.3 起已经没有这个判断（_sendEncodings 里只剩 fbDepth == 24）。
# 所以按软件包当前的 core/rfb.js 生成一份去掉这个判断的，只在 noVNC 单元自己的挂载空间里盖上去，系统软件包的文件不动。
# 不认识的版本（写法变了、已经没有这个判断）就不盖。设计 22 第十二节。
NOVNC_RFB = NOVNC_WEB + "/core/rfb.js"
NOVNC_PATCH_DIR = ETC_DIR + "/novnc"
NOVNC_RFB_PATCHED = NOVNC_PATCH_DIR + "/rfb.js"

# 一套工作区里的「环境」（data 目录、桌面配置、私有 Chrome、智能体）装好的版本。
# 模板、setup 目录里的脚本或 agents.conf 变了就加一；记录里的版本低于它的套，需要重新 setup。
SETUP_VERSION = 1
SETUP_DIR = LIB_DIR + "/setup"
# setup 脚本用退出码把「哪些智能体没装上」告诉 ctl：SETUP_PARTIAL_BASE + 位掩码。
# root 只看进程退出码，不读家目录里任何文件（NFR-06）。
SETUP_PARTIAL_BASE = 100
AGENT_IDS = ("codex", "claude", "grok", "deepseek")

# 整机共享的桌面软件（apt）。版本就是 Ubuntu 22.04 仓库里的：Xfce 4.16、xrdp 0.9.17、TigerVNC 1.12。
# 不装推荐包（会带上显示管理器等不需要的东西），所以桌面要用的几个小件列在这里。
HOST_PACKAGES = (
    "xfce4", "xfce4-terminal", "dbus-x11", "xrdp", "tigervnc-standalone-server",
    "tigervnc-tools", "xfonts-base", "fonts-noto-cjk", "xdg-utils",
    # setfacl：文件通道的 ACL（wsNN 和 wsNNf 都能读写同步目录，见 14-文件同步设计.md 第十一节）
    "acl",
    # 浏览器里的远程桌面（noVNC 网页和 websocket 转发，设计 17）。网页文件来自系统软件包，不是工作区给的。
    "novnc", "websockify",
    # 远程桌面里的中文输入法（拼音，见 10-桌面与智能体设计.md 第五节 c）。云拼音 fcitx5-module-cloudpinyin 只是推荐包，
    # 不装推荐包就不会装上：它会把正在打的字发到外部服务器。
    "fcitx5", "fcitx5-pinyin", "fcitx5-frontend-gtk3", "fcitx5-frontend-qt5", "fcitx5-config-qt",
    # pip3：通讯区的 setup 用它把缓存里的 OCR wheel 离线装进自己的家目录（--no-index --no-deps --target，设计 24 D1）。
    # 只是一个本地安装工具，不会联网；不装推荐包，所以不会带上编译工具链。
    "python3-pip",
)
# 版本前缀：装完后核对（只报告，不拦着）。按系统版本分：22.04 是我们一直在真机上用的；24.04 的数字来自 24.04 的软件包索引
# （xfce4 4.18、xrdp 0.9.24、tigervnc 1.13.1），2026-11-09 查的，还没在 24.04 真机上跑过。
HOST_PACKAGE_VERSIONS_BY_OS = {
    "22.04": {"xfce4": "4.16", "xrdp": "0.9.17", "tigervnc-standalone-server": "1.12."},
    "24.04": {"xfce4": "4.18", "xrdp": "0.9.24", "tigervnc-standalone-server": "1.13."},
}
HOST_PACKAGE_VERSIONS = HOST_PACKAGE_VERSIONS_BY_OS["22.04"]   # 基线（没读到系统版本时用）
# Chrome 的运行库（取自 google-chrome-stable 157 的 Depends，Ubuntu 22.04 上的名字）。
# 24.04 做了 64 位 time_t 的库改名：下面 CHROME_T64_RENAMED 里的 8 个在 24.04 里只是虚拟包（真实的包名多了 t64 后缀，
# 2026-11-09 对照 24.04 的软件包索引查实）。按 22.04 的名字检查，dpkg-query 永远报「没装」，所以按系统版本换名字（osinfo.py）。
# Chrome 本体不装进系统：每套工作区有自己私有的一份，解包在自己的家目录里。
CHROME_RUNTIME_PACKAGES = (
    "ca-certificates", "fonts-liberation", "libasound2", "libatk-bridge2.0-0", "libatk1.0-0",
    "libatspi2.0-0", "libcairo2", "libcups2", "libcurl4", "libdbus-1-3", "libexpat1", "libgbm1",
    "libglib2.0-0", "libgtk-3-0", "libnspr4", "libnss3", "libpango-1.0-0", "libudev1", "libvulkan1",
    "libx11-6", "libxcb1", "libxcomposite1", "libxdamage1", "libxext6", "libxfixes3",
    "libxkbcommon0", "libxrandr2", "wget", "xdg-utils",
)
# 主机自带的 xrdp 服务不能开着：它会在主机上监听 0.0.0.0:3389，与「不暴露」相反。
HOST_XRDP_UNITS = ("xrdp.service", "xrdp-sesman.service")
# ctl 自己的 apt 目录：Chrome 的源、密钥、列表、下载缓存都在这里，不碰主机的 /etc/apt（主机装过 Chrome 时
# 它已经有一个同名的源，再加一份会让主机的 apt update 报 Signed-By 冲突）。
CHROME_APT_DIR = "/var/cache/workspace-mgr/chrome-apt"
CHROME_APT_URL = "https://dl.google.com/linux/chrome-stable/deb/"
CHROME_PACKAGE = "google-chrome-stable"
APT_LOCK_TIMEOUT = 600

RUNTIME = "/usr/bin/orca-ide"
OS_RELEASE = "/etc/os-release"
PAM_SSHD = "/etc/pam.d/sshd"
PAM_MODULE_PATHS = (
    "/lib/x86_64-linux-gnu/security/pam_clear_rhost.so",
    "/usr/lib/x86_64-linux-gnu/security/pam_clear_rhost.so",
)
PASSWD_FILE = "/etc/passwd"
MEMINFO = "/proc/meminfo"
SYSCTL_IP_FORWARD = "/proc/sys/net/ipv4/ip_forward"
SYSCTL_ROUTE_LOCALNET = (
    "/proc/sys/net/ipv4/conf/all/route_localnet",
    "/proc/sys/net/ipv4/conf/default/route_localnet",
)

SUPPORTED_OS_ID = "ubuntu"
SUPPORTED_OS_VERSION = "22.04"                  # 基线：原来唯一支持的版本，真机上一直在用
SUPPORTED_OS_VERSIONS = ("22.04", "24.04")
EXPERIMENTAL_OS_VERSIONS = ("24.04",)           # 实验性：放行，但没有在真机上完整验证过（设计 16）
SUPPORTED_MACHINE = "x86_64"
CHROME_T64_RENAMED = (
    "libasound2", "libatk-bridge2.0-0", "libatk1.0-0", "libatspi2.0-0", "libcups2", "libcurl4", "libglib2.0-0", "libgtk-3-0",
)
# 24.04 默认限制普通用户创建用户命名空间（AppArmor）。工作区里 Chrome 的沙箱靠它（没用 setuid），所以安装时把它改回 22.04 的默认。
USERNS_RESTRICT = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

DNS_SERVERS = ("1.1.1.1", "8.8.8.8")

NFT_FAMILY = "inet"
NFT_TABLE = "wsiso"
# host-status 用这几段文字确认表里的关键规则还在，而不只是表名在。
NFT_REQUIRED = (
    "chain input {",
    "chain forward {",
    'iifname "veth-ws*" drop',
    'iifname "veth-ws*" oifname "veth-ws*" drop',
)

IDS = tuple("ws0%d" % i for i in range(1, 9))
# 自己指定的用户名（2026-11-20，管理员：创建时可以自己指定用户名称，不指定就用编号）。只换 Linux 用户和家目录
# （/home/<用户名>），编号 wsNN 仍用于单元、网络、端口、页面。规则：小写字母开头，后面小写字母、数字、- _，共 2～16 个字符
# （useradd 默认的写法收窄一些，也不会和 systemd 单元名、路径里的分隔符混淆）。像编号的名字（ws 加数字，或再加 f）
# 只能是这一套自己的编号：否则会和以后的某一套、或者某一套的文件通道用户撞名。已有的系统用户或组一律不收（不能接管别人的账号）。
USER_NAME_RE = re.compile(r"[a-z][a-z0-9_-]{1,15}", re.ASCII)
USER_LIKE_ID_RE = re.compile(r"ws[0-9]+f?", re.ASCII)
# 不管系统里现在有没有，这些名字都不收：系统账号、发行版的默认账号、本系统自己的账号。记录里写成这些也当作损坏
RESERVED_USERS = frozenset((
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data", "backup",
    "list", "irc", "gnats", "nobody", "nogroup", "admin", "sudo", "adm", "wheel", "staff", "users", "ubuntu", "debian",
    "sshd", "syslog", "messagebus", "polkitd", "lxd", "pollinate", "tss", "uuidd", "tcpdump", "landscape", "fwupd-refresh",
    "usbmux", "dnsmasq", "avahi", "colord", "geoclue", "pulse", "rtkit", "kernoops", "saned", "whoopsie", "xrdp",
    "wsmgr", "wsegress", "workspace", "orca",
))
# 本系统建的用户在 passwd 的注释（GECOS）一栏写这个；自己指定的用户名，删、锁之前都要核对它（不是本系统建的不碰）
USER_MARK = "workspace-mgr %s"

# 端口组（设计 18）：管理员电脑上，一台服务器的管理页面和工作区只能用本机的同一个端口（访问链接、管理服务的 Host 检查都认端口），
# 同时连两台服务器就会抢端口。安装时可以给服务器选一组端口，每组整体差 1000：
#   0 组（默认）：工作区 6768 到 6775，管理页面 6779
#   1 组：7768 到 7775，7779；2 组：8768 到 8775，8779；3 组：9768 到 9775，9779
# 远程桌面（33890 起）和浏览器桌面（35890 起）不分组。
# 组号记在管理服务的配置文件 MGR_CONFIG_FILE 的 portGroup 里（没有这一项就是 0 组），每次运行时由 cli 读出来，
# 再调用 use_port_group 改下面三个值；程序里其他地方一律读 config.PORT_MIN 这几个名字，不要 from config import。
MGR_CONFIG_FILE = "/opt/workspace-mgr/config.json"
PORT_GROUPS = (0, 1, 2, 3)
PORT_GROUP_STEP = 1000
_BASE_PORT_MIN = 6768
_BASE_PORT_MAX = 6775
_BASE_MGMT_PORT = 6779


def group_ports(group):
    """某一组的 (工作区最小端口, 工作区最大端口, 管理端口)。"""
    if group not in PORT_GROUPS:
        raise ValueError("端口组只能是 0 到 3")
    offset = group * PORT_GROUP_STEP
    return _BASE_PORT_MIN + offset, _BASE_PORT_MAX + offset, _BASE_MGMT_PORT + offset


def group_of_port(port):
    """工作区端口属于哪一组；不是任何一组的工作区端口返回 None。"""
    if type(port) is not int:
        return None
    for group in PORT_GROUPS:
        low, high, _ = group_ports(group)
        if low <= port <= high:
            return group
    return None


def use_port_group(group):
    global PORT_GROUP, PORT_MIN, PORT_MAX, MGMT_PORT
    PORT_MIN, PORT_MAX, MGMT_PORT = group_ports(group)
    PORT_GROUP = group


PORT_GROUP = 0
PORT_MIN, PORT_MAX, MGMT_PORT = group_ports(0)
SUBNET_PREFIX = "10.200."

MANAGED_MARKER = "# managed-by: workspace-mgr"

# 所有子进程都只拿到这两个变量，不继承调用者的环境（避免 SSH_* 变量传下去，并固定输出语言）。
CHILD_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

TEMPLATE_DIR = LIB_DIR + "/templates"
PROXY_BIN = LIB_DIR + "/workspace-proxy"
XFER_BIN = LIB_DIR + "/xfer-server"  # 文件通道的受限强制命令（设计 26），通讯区钥匙的 command= 指向它

# 代理出口：每套一个上游代理，这一套的联网流量在它自己的命名空间里被强制转给它。设计见 docs/02-设计/11-代理出口设计.md。
# 配置（含账号口令）放在 root 专用的目录里，文件名是 wsNN.conf；账号口令不进 state.json、日志和命令行参数。
EGRESS_DIR = ETC_DIR + "/egress"
EGRESS_BIN = LIB_DIR + "/workspace-egress"
EGRESS_NFT = "egress.nft"  # 在 TEMPLATE_DIR 里，所有套相同
EGRESS_TCP_PORT = 15001  # 命名空间内 127.0.0.1 上的转发端口，各套互不相干（各在各的命名空间里）
EGRESS_DNS_PORT = 15053
EGRESS_UID = 64800  # 写死在 egress.nft 和 wsNN-egress.service 里
# egress.nft 里那条 drop 的 comment：规则在不在、是不是这一版、和现在的配置对不对得上，看它。
# 每套生成的文件里是「wsegress-v3 编号 摘要」
EGRESS_RULES_MARK = "wsegress-v3"
EGRESS_TABLE = "wsegress"
EGRESS_LEGACY_TABLE = "wsegress_pin"  # 只在 5.1.4 用过，现在合进了 wsegress
# 代理配的是主机名时，转发程序要自己查这个名字：只许它问这两台（和 templates/resolv.conf 一致）
EGRESS_RESOLVERS = ("1.1.1.1", "8.8.8.8")
EGRESS_TYPES = ("socks5", "http")
EGRESS_MAX_REQUEST_BYTES = 1024

# 每套自己的环境特征（machine-id、时区、语言、屏幕分辨率）。目录 0700 root：工作区能读 /etc，别人读得到就白做了。
# 设计见 docs/02-设计/12-环境特征设计.md。
IDENTITY_DIR = ETC_DIR + "/identity"
IDENTITY_MAX_REQUEST_BYTES = 512
IDENTITY_DEFAULTS = {"timezone": "America/Los_Angeles", "locale": "C.UTF-8", "screen": "1600x900"}
ZONEINFO_DIR = "/usr/share/zoneinfo"

# 文件通道：每套一个以专用用户 wsNNf 身份运行的 sshd（在这一套自己的命名空间里，只监听 10.200.N.2:2222），给本机的 Mutagen、
# sftp、rsync 用；它只看得见 /home/wsNN/data，两边都能读写靠 ACL。管理员经 root 的 ssh 用 ProxyJump 到它，服务器上没有新的对外监听。
# 配置、主机密钥、授权公钥放在 root 专用目录 SSH_DIR/wsNN（单元里只读绑定到 /run/ws-files）。设计见 docs/02-设计/14-文件同步设计.md。
# wsNNf 的家目录在 FILES_HOME_DIR/wsNN（Mutagen 的代理程序装在这里），以 wsNN 运行的单元都看不到这个目录。
SSH_DIR = ETC_DIR + "/ssh"
FILES_HOME_DIR = "/var/lib/workspace-files"
# 每一套的家目录在这里（/home/wsNN）。只有 homefile.py 以 root 读里面的两个小文件：远程桌面口令、微信桥状态
HOMES_ROOT = "/home"
# 拆除不留东西（residue.py）：主机上和一个用户名、uid 有关、可能留下来的地方。只有测试会换
PROC_DIR = "/proc"
NETNS_DIR = "/run/netns"
LINGER_DIR = "/var/lib/systemd/linger"
CRONTAB_DIR = "/var/spool/cron/crontabs"
RUN_USER_DIR = "/run/user"
MAIL_DIRS = ("/var/mail", "/var/spool/mail")
HOST_TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
FILES_USER_SUFFIX = "f"
RDP_DIR = ETC_DIR + "/" + RDP_DIR_NAME
FILES_NS_PORT = 2222
FILES_MAX_KEYS = 5
FILES_MAX_REQUEST_BYTES = 2048
FILES_DEFAULT_DIR = "data"  # 默认同步的目录：/home/wsNN/data（每套创建时就有，只有这套的用户能进）

# ---- 两种类型：工作区（work，原来的）和通讯区（comm，只放微信和微信桥，设计 24）----
ROLE_WORK = "work"
ROLE_COMM = "comm"
ROLES = (ROLE_WORK, ROLE_COMM)
DEFAULT_CONTACT = "主控"          # 通讯区里小号给大号设的备注名，默认值
CONTACT_MAX_CHARS = 32
# 通讯区里微信桥认的微信号（设计 24 D5）：每个号一行，备注名 + 默认智能体；最多 5 个，每个号各开各的会话
# （管理员 2026-11-19：以前是「微信号 + 群合计最多 4 个」，改成微信号最多 5 个、群另外最多 5 个，各算各的）
CONTACTS_MAX = 5
CONTACT_AGENTS = ("claude", "codex")
# 每个号的智能体可以指定模型和推理强度（管理员 2026-11-18）。模型名只许字母、数字、点、下划线、连字符（会拼进启动命令，
# 由 Orca 敲进终端的 shell，所以不能有任何要 shell 解释的字符）；强度按智能体分：claude --effort、codex 的 model_reasoning_effort
CONTACT_MODEL_RE = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
# Codex 的 max、ultra：codex-cli 0.167.1 认，gpt-6.2-astra 等模型支持（2026-11-18）
CONTACT_EFFORTS = {"claude": ("low", "medium", "high", "xhigh", "max"),
                   "codex": ("minimal", "low", "medium", "high", "xhigh", "max", "ultra")}
CONTACTS_FILE = "contacts.json"     # 控制目录里给微信桥读的名单（root 写，微信桥只读）
# 微信群（设计 27 D6-2）：最多 GROUPS_MAX 个（和微信号分开算）；每个群的成员白名单 1 到 GROUP_MEMBERS_MAX 个名字。
# 群名、成员名、小号在群里的名字、新保存的微信号名字都不许有括号：群的标题是「群名(人数)」，带括号的名字会和人数搅在一起
# （D6-1：标题末尾带「(数字)」的一律不当私聊）
GROUPS_MAX = 5
GROUP_MEMBERS_MAX = 10
NAME_BRACKETS = "()（）[]【】"
# 通讯区是共享型：不计入独占内存额度；CPU 忙时让着工作区；整机内存真不够时先被回收（设计 23 第 12.2 节）
COMM_CPU_WEIGHT = 20
COMM_OOM_SCORE_ADJ = 800
COMM_HEADROOM_MB = 512           # 启动通讯区时，整机可用内存至少要比它的软上限多这么多
# 通讯区单独计数同时运行的套数，不占工作区的 MAX_RUNNING 名额（设计 23 第 12.2 节）。limits.conf 没写 MAX_SHARED 时用这个
DEFAULT_MAX_SHARED = 1
MAX_SHARED_LIMIT = 8
COMM_DROPIN = "50-workspace-comm.conf"
# 通讯区用的软件（微信 .deb、OCR wheel）：版本和 SHA256 写死在 COMM_SPEC_FILE，缓存在 COMM_CACHE_DIR（root 所有、工作区只读）
COMM_SPEC_FILE = LIB_DIR + "/comm/comm-packages.json"
COMM_CACHE_DIR = "/var/cache/workspace-mgr/comm"
COMM_UPLOAD_DIR = "/var/tmp/workspace-mgr-comm"   # 安装面板代为上传时放这里，核对 SHA256 后才移进缓存
COMM_DOWNLOAD_TIMEOUT = 1500
WXBRIDGE_DIR = LIB_DIR + "/wxbridge"
# 组件开关里的「微信桥」（设计 19、24）：微信桥是桌面里 Xfce 自启动拉起的进程，root 不读写通讯区的家目录，也不能只杀其中一个进程。
# 所以和 machine-id 一样：root 专用目录里每套一个子目录（父目录 0700，别的套进不去），经桌面单元的 BindReadOnlyPaths
# 只绑进这一套，成为 WXBRIDGE_CTL_MOUNT。关掉 = 在里面放一个 WXBRIDGE_OFF_FILE，打开 = 删掉。微信桥入口启动时先看它，运行中的微信桥也轮询它。
# 挂载点放在桌面单元自己的私有 /tmp 里（PrivateTmp=yes，每次启动都是新的）：systemd 要先建挂载点再绑，放在 /run 下时
# 建在各套共用的主机 /run 上，别的套（包括智能体所在的工作区）都能看到这个名字（D1 真机验收 D1-5）。
WXBRIDGE_CTL_DIR = ETC_DIR + "/wxbridge"
WXBRIDGE_CTL_MOUNT = "/tmp/.wxbridge-control"
# 4.6.0-comm 用过的挂载点：主机 /run 上留下的空目录，没有通讯区桌面在运行时由 start 删掉
WXBRIDGE_LEGACY_MOUNT = "/run/wxbridge-control"
WXBRIDGE_OFF_FILE = "off"
# 管理页面上的「人工模式 / 自动模式」开关（wxbridge-mode）：控制目录里 {"mode": "manual"|"auto", "seq": 毫秒数}。
# 微信桥发现 seq 比自己上次处理的新，就建（manual）或删（auto）自己家目录里的 pause 文件；之后桌面图标、/暂停、/继续照旧能拨，谁后动听谁的。
WXBRIDGE_MODE_FILE = "mode.json"
# 目标工作区的家目录（一行，比如 /home/alice）：2026-11-20 起用户名可以自己指定，微信桥默认在目标的家目录里开终端，
# 不能再按 /home/<编号> 算。root 写，微信桥只读（run.target_home）
WXBRIDGE_TARGET_HOME_FILE = "target-home"

# ---- Orca 通道 orcalink（设计 25）：通讯区 → 它的目标工作区的 Orca 端口，单向、一个端口 ----
# 规则运行时插进 wsiso 表的 forward 链最前面，注释带这个前缀（对账只认它）：<前缀>-<通讯区>-<目标>-<目标端口>-new|est-out|est-back
# （分隔符是连字符：nft 命令行里不加引号的字符串不许有冒号）
ORCALINK_RULE_PREFIX = "workspace-mgr-orcalink"
ORCALINK_NFT_FAMILY = "inet"
ORCALINK_NFT_CHAIN = "forward"
# 通讯区命名空间里的本机转发（wsNN-orcalink.service，workspace-proxy）和配对的一次性单元（wsNN-orcapair.service）
ORCALINK_UNIT_TEMPLATE = "wsNN-orcalink.service"
ORCAPAIR_UNIT_TEMPLATE = "wsNN-orcapair.service"
ORCAPAIR_SCRIPT = LIB_DIR + "/setup/ws-orcapair.sh"
# 配对链接只在这个 root 专用的临时文件里（0600），用完即删；经 LoadCredential 交给一次性单元
ORCAPAIR_FILE_PREFIX = RUN_DIR + "/pair-"
ORCAPAIR_TIMEOUT = 120

# ---- 文件互传通道 filelink（设计 26）：通讯区 → 目标工作区文件通道的 2222，钥匙只能跑 xfer-server，只碰 data/transfer ----
# 规则和 Orca 通道同一套对账（orcalink.reconcile）：注释前缀不同，端口是 FILES_NS_PORT
FILELINK_RULE_PREFIX = "workspace-mgr-filelink"
XFER_DIR = "transfer"  # 目标的 data 目录下的交换目录，里面只有 in/ 和 out/
# 钥匙交给通讯区的一次性单元（wsNN-xferkey.service）：私钥和钉住的主机公钥经 LoadCredential，用完即删
XFERKEY_UNIT_TEMPLATE = "wsNN-xferkey.service"
XFERKEY_SCRIPT = LIB_DIR + "/setup/ws-xferkey.sh"
XFERKEY_FILE_PREFIX = RUN_DIR + "/xferkey-"
XFERHOST_FILE_PREFIX = RUN_DIR + "/xferhost-"
XFERKEY_TIMEOUT = 60

# ---- 本地算力站（设计 29）：每套一个专用账号 wsNNc，只能经 sshd 的 Match 配置跑网关 compute-gate ----
COMPUTE_STATE_DIR = "/var/lib/workspace-compute"   # <套>/policy.json、pair.json；root 的，账号只读
COMPUTE_KEYS_DIR = "/etc/workspace-compute/keys"   # 账号名 → authorized_keys（root 的，账号改不了；sshd 的 AuthorizedKeysFile 指向这里）
COMPUTE_RUN_DIR = "/run/workspace-compute"         # <套>/gate.sock：网关在线时才有
COMPUTE_GATE_BIN = "/usr/local/sbin/compute-gate"
COMPUTE_SHELL = "/bin/sh"                          # sshd 经用户的 shell 运行强制命令，nologin 不行；钥匙带 restrict，强制命令只能是网关
COMPUTE_MAX_REQUEST_BYTES = 4096
COMPUTE_PAIR_DAYS = (1, 30)                        # 配对文件有效期（天）的范围
COMPUTE_PAIR_DEFAULT_DAYS = 7
COMPUTE_STATION_COMMENT = "compute-station"        # 长期钥匙的注释（配对成功后登记）
COMPUTE_PAIR_COMMENT = "compute-pair-"             # 一次性钥匙的注释前缀，后面是配对编号
# 配对登记（设计 29 第十节）：网关（wsNNc）把电脑交上来的长期公钥写进 /run/workspace-compute/<套>/pair-request.json，
# 这个 path 单元看到文件就以 root 运行 workspace-ctl compute register-key <套>，结果写回 pair-result.json。
COMPUTE_REGISTER_UNIT = "workspace-compute-register@%s.path"

BIN = {
    "nft": "/usr/sbin/nft",
    "ip": "/usr/sbin/ip",
    "ss": "/usr/bin/ss",
    "sshd": "/usr/sbin/sshd",
    "ssh-keygen": "/usr/bin/ssh-keygen",
    "openssl": "/usr/bin/openssl",
    "chown": "/usr/bin/chown",
    "systemctl": "/usr/bin/systemctl",
    "iptables": "/usr/sbin/iptables",
    "useradd": "/usr/sbin/useradd",
    "userdel": "/usr/sbin/userdel",
    "pkill": "/usr/bin/pkill",
    "passwd": "/usr/bin/passwd",
    "getent": "/usr/bin/getent",
    "id": "/usr/bin/id",
    "sudo": "/usr/bin/sudo",
    "python3": "/usr/bin/python3",
    "journalctl": "/usr/bin/journalctl",
    "apt-get": "/usr/bin/apt-get",
    "dpkg-query": "/usr/bin/dpkg-query",
    "env": "/usr/bin/env",
    "locale": "/usr/bin/locale",
    "curl": "/usr/bin/curl",
    "sha256sum": "/usr/bin/sha256sum",
    "mv": "/usr/bin/mv",
    "chmod": "/usr/bin/chmod",
    "rm": "/usr/bin/rm",
}
