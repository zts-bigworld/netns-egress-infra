# netns-egress-infra

用 Linux network namespace 和 nftables，把不可信的算力工作区关进一个**只能从单一出口出网**的笼子里。代理挂掉时整片网络直接失败，而不是悄悄回落到宿主机的真实出口。

适用场景：算力在 A 地、出口必须在 B 地；或者工作区进程不允许拥有任何"直接联网"的能力。

## 拓扑

```
        ┌──────────────────────┐          ┌──────────────────────┐
        │   edge（出口节点）    │◄───TLS───│  node（算力节点）      │
        │   :443 VLESS Reality │          │  ┌────────────────┐  │
        │   :443/udp Hysteria2 │          │  │ netns: 工作区   │  │
        └──────────────────────┘          │  │ 10.200.1.2/24  │  │
                                          │  └───────┬────────┘  │
                                          │   veth   │           │
                                          │  ┌───────┴────────┐  │
                                          │  │ host 10.200.1.1│  │
                                          │  │ :10899 bridge  │  │
                                          │  └────────────────┘  │
                                          └──────────────────────┘
```

工作区进程看得见的世界只有 `10.200.1.1`。它既不知道出口节点在哪，也没有第二条路可走。

## 三层 fail-closed

任何一个环节断掉，结果都是**断网**，不是**直连**。

| 层 | 机制 | 崩溃后的表现 |
|---|---|---|
| 1. 转发程序 | nft 把工作区所有 TCP 重定向到 `127.0.0.1:15001` | 端口无人监听，连接被拒 |
| 2. 命名空间防火墙 | 非 53 的 UDP、ICMP、IPv6 一律 `drop`；转发程序只能连 `10.200.1.1:10899` | 无路可走 |
| 3. 宿主机转发链 | `table inet wsiso`（priority `-10`）对 `veth-ws*` 一律 `drop` | 即使日后出现 NAT/MASQUERADE 也出不去 |

宿主机侧**刻意不做 MASQUERADE**。这是设计选择：让"配置错误"表现为断网，而不是表现为"从错误的 IP 出去了"。

## 目录

```
edge/                     出口节点
├── sshd/zzz-jump.conf     专用跳板账号：只允许 -L，只允许一个目标
├── fail2ban/              sshd + recidive 双 jail
├── xray/                  VLESS Reality 服务端模板
└── hysteria/              Hysteria2 服务端模板

node/                     算力节点
├── net/net-up.sh          建 netns、veth、路由、装出口规则
├── net/net-down.sh        拆
├── firewall/ws-firewall.nft   宿主机侧基线（wsiso 表）
├── firewall/wsegress.nft      命名空间内的出口规则（wsegress 表）
├── systemd/               单元编排与启动顺序
├── bin/                   workspace-ctl、巡检脚本、完整性基线
└── lib/                   主程序与 Go 写的出口转发器
```

## 关键实现细节

**为什么 veth 要在命名空间里建。** 多套工作区开机时网络单元并发启动，如果先建在宿主机上再挪进去，各套的 veth 会撞名，导致其中一套网络单元失败、连带工作区和桌面都起不来。

**为什么用 `ip daddr` 而不是 `oifname "lo"`。** OUTPUT 钩子里 `oifname` 是重定向之前选定的网卡，重定向后的包它并不等于 `lo`。

**转发程序为什么用独立 uid（64800）。** 规则按 `meta skuid` 分流：root 用于自检（只能连内网），64800 用于转发（只能连配置的代理），其余一切进程走重定向。

**systemd 顺序。** `ws-firewall → ws02-net（nft 装不上则整个单元失败）→ ws02-egress → 工作区`，用 `Requires/After/Before` 固化。重启后 netns 是新建的，规则随单元一起重建，不依赖任何手工步骤。

## 部署

脚本里使用的是绝对路径，节点名以 `ws02` 为例。换机器时把所有 `ws02` 替换成自己的实例名即可；`node/lib/templates/` 下有 `wsNN` 形式的通用模板。

```sh
install -m 0755 node/net/net-up.sh /etc/workspace-mgr/ws02/net-up.sh
install -m 0644 node/firewall/ws-firewall.nft /etc/workspace-mgr/ws-firewall.nft
install -m 0644 node/firewall/wsegress.nft /etc/workspace-mgr/egress/ws02.nft
cp node/systemd/*.service node/systemd/*.timer /etc/systemd/system/
nft -c -f /etc/workspace-mgr/ws-firewall.nft   # 先检查再加载
```

## 关于本仓库的内容

- 不含任何真实 IP、密钥、口令、主机名。`<VLESS_UUID>`、`<REALITY_PRIVATE_KEY>`、`<OBFS_PASSWORD>` 等都是占位符，部署时自行生成。
- 示例配置里的 `www.bing.com` 是 Reality 的回落目标，可替换为任意合适的站点。
- SSH 加固与 fail2ban 部分与出口架构无强耦合，可按需取用。

## 已知取舍

- **单出口即单点。** 出口节点挂了，所有工作区断网。这是 fail-closed 的代价，不是缺陷。
- **不做 MASQUERADE。** 任何需要"从宿主机 IP 直连"的场景都必须显式开洞，不能让所有工作区继承。
- **IPv6 在工作区内被完全禁用。** 如果将来需要 IPv6 出口，得单独设计，不能简单放开。
