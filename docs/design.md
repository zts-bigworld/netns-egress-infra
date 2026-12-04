# 设计说明

## 1. 寻址与接口

| 角色 | 地址 | 说明 |
|---|---|---|
| 宿主机 veth | `10.200.1.1/24` | 工作区唯一可见的网关 |
| 命名空间 veth | `10.200.1.2/24` | 接口名固定为 `veth-ns` |
| 出口转发程序 | `127.0.0.1:15001`（TCP）/ `:15053`（DNS） | 由 nft 重定向进入 |
| 宿主机桥接 | `10.200.1.1:10899` | 转发程序唯一允许连接的地址 |

每个工作区一对 veth、一个 netns、一份生成的 `wsNN.nft`。网段 `10.200.1.0/24` 可以按需改，但要同步改 `net-up.sh` 里的三个常量。

## 2. 规则分流（wsegress 表）

命名空间内所有出向流量按 uid 分三条路：

```
meta skuid 64800  →  forwarder   只能连 10.200.1.1:10899
meta skuid 0      →  root_out    只能连内网，公网 reject（用于自检，不能走代理）
其余               →  重定向      TCP → :15001，UDP/53 → :15053，其它 drop
```

这样设计的原因：自检进程必须能看到"真实的失败"，如果它也走重定向，自检就会被自己骗过去，永远返回成功。

`filter_out` 末尾那条 `drop` 带有版本标记。控制程序每 30 秒核对一次标记，规则被改掉或版本对不上就重装——防的是有人手工 `nft flush` 之后忘了恢复。

## 3. 宿主机侧（wsiso 表）

```
chain input    : veth → 已建立连接放行；veth → 10.200.1.1:10899 放行；其余 drop
chain forward  : veth → veth drop；veth → 私网/链路本地/CGNAT drop；其余 drop
```

优先级 `filter - 10`，**先于** ufw 或其它任何规则表执行。这一点很重要：如果只是"没有 NAT 所以出不去"，那是依赖外部条件的巧合；显式 drop 才是策略。

## 4. 启动顺序

```
ws-firewall.service     装 wsiso 表
   ↓ Requires
ws02-net.service        建 netns/veth/路由，装 wsegress 表
   ↓ Requires
ws02-egress.service     起转发程序（uid 64800）
   ↓ BindsTo
ws02.service            起工作区
```

`net-up.sh` 用 `set -eu`，且 nft 装载失败会让整个单元失败。也就是说：**规则装不上，工作区就不会启动**，而不是"先起来再说"。

## 5. 验证 fail-closed 是否真的成立

在命名空间里以工作区用户身份执行：

```sh
# 1. 正常出口应当被改写为出口节点的 IP
ip netns exec ws02 setpriv --reuid=1501 --regid=1501 --clear-groups \
  curl -s https://ifconfig.co

# 2. IPv6 必须连不上
ip netns exec ws02 curl -sS -6 https://[2606:4700:4700::1111]/   # 期望连接失败

# 3. 非 53 的 UDP 必须被丢弃，QUIC 不可用
ip netns exec ws02 nft list chain inet wsegress filter_out | grep drop

# 4. 转发程序停掉后，工作区应当立即断网而不是回落
systemctl stop ws02-egress
ip netns exec ws02 setpriv --reuid=1501 --regid=1501 --clear-groups \
  curl -sS --max-time 5 https://ifconfig.co                  # 期望连接被拒
systemctl start ws02-egress

# 5. root 在命名空间内不得直连公网
ip netns exec ws02 curl -sS --max-time 5 https://1.1.1.1     # 期望 000 / reset
```

第 4 步是关键。如果停掉转发程序之后工作区还能上网，说明某处存在回落路径，整套隔离不成立。

## 6. 与其它防火墙表共存

同机上常驻的 ufw、Docker、面板类软件都会往 `filter` 的 forward 钩子塞放行规则，而且它们的默认策略是 drop，会把 veth 的流量一起掐掉。`ws-fw-compat` 负责在这些表里插入"放行 veth"的规则，并由 timer 定期重放（对方 reload 时会把这些规则冲掉）。

它只解决**共存**，不承担**隔离**——隔离始终由 `wsiso` 表的 drop 保证，两者不在同一层。
