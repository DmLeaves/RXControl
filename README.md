# RXControl

自托管的节点池和订阅管理面板。导入节点分享链接，按标签或手动选择生成订阅，供 v2rayN、Shadowrocket（小火箭）和 Clash / Mihomo 使用。

[下载最新版](https://github.com/DmLeaves/RXControl/releases/latest) · [历史版本](https://github.com/DmLeaves/RXControl/releases) · [配套节点工具 Rx-ui](https://github.com/DmLeaves/Rx-ui)

本仓库仅用于程序分发和版本更新。安装包、更新清单和校验文件在 **Releases** 中发布。当前版本不在此提供项目源码。

## 功能

- **节点池**  支持批量导入、标签筛选、归属查询、批量命名和定期检测。
- **订阅管理**  可选择全部节点、指定节点或按标签自动更新。每份订阅可分别复制三种客户端链接。
- **[节点副本](#节点副本)**  同一入口可以为多个用户分配独立凭据、流量额度和订阅。
- **链式代理**  可导入第三方落地链接，或用 Rx-ui 自建两端。同一台无面板中继可用一个 sing-box 进程连接多个落地。
- **中转订阅**  支持批量添加 HTTP CONNECT 和 SOCKS5 上游，可选 Hysteria2 和 WireGuard 入口。

## 安装与更新

在支持 systemd 的 Linux 服务器上执行。首次安装和后续升级使用同一条命令，脚本自动识别 amd64 或 arm64，并校验安装包。已有安装请先备份 `/var/lib/rxcontrol/`、`/etc/rxcontrol.env` 和自定义服务配置。

```bash
curl -fLsS https://github.com/DmLeaves/RXControl/releases/latest/download/update.sh -o rxcontrol-update.sh && sudo sh rxcontrol-update.sh
```

| 需要的文件 | 下载 |
| --- | --- |
| Linux x86_64 | [RXControl-linux-amd64.tar.gz](https://github.com/DmLeaves/RXControl/releases/latest/download/RXControl-linux-amd64.tar.gz) |
| Linux aarch64 | [RXControl-linux-arm64.tar.gz](https://github.com/DmLeaves/RXControl/releases/latest/download/RXControl-linux-arm64.tar.gz) |
| 自动更新与完整性校验 | [manifest.json](https://github.com/DmLeaves/RXControl/releases/latest/download/manifest.json) · [SHA256SUMS](https://github.com/DmLeaves/RXControl/releases/latest/download/SHA256SUMS) |

GitHub 自动生成的 **Source code** 压缩包仅包含分发说明。手动安装时请下载对应架构的程序包，在空目录解压后运行 `sudo sh ./install.sh ./rxcontrol`。

## 首次登录

1. 在服务器运行 `sudo rxcontrol setup-code`，取得一次性绑定码。升级后已绑定的管理员可跳过这一步。
2. 服务默认监听 `127.0.0.1:8080`。在自己的电脑执行下面的 SSH 命令，替换服务器账号和地址，再打开 [管理面板](http://127.0.0.1:8080)。
3. 在网页填入绑定码，使用 Google Authenticator 等验证器扫描随后显示的二维码，提交 6 位动态码。第二台手机可在侧栏选择 **添加备用验证器**。

```bash
ssh -N -L 8080:127.0.0.1:8080 user@server.example.com
```

**让其他设备更新订阅**时，需要使用它们能访问的地址。可将 HTTPS 反向代理指向 `127.0.0.1:8080`，在 `/etc/rxcontrol.env` 设置 `RXCONTROL_PUBLIC_URL=https://sub.example.com`，替换为实际域名后运行 `sudo systemctl restart rxcontrol`。

## 在节点池查找线路

从 v1.3.0 起，节点池按线路排列，流量副本紧跟原入口。点击节点名称或右侧 **⋯** 打开详情，查看完整地址、归属、用量和常规订阅范围。复制链接和二维码仍可在列表直接操作。

- **按类型筛选**　切换中继、落地、副本、独立或中转，可叠加状态、协议和标签。点列表里的标签即可筛选，点筛选条件旁的 × 可单独移除。
- **追踪线路**　点「类型 / 线路」列中的关联节点，或从详情点 **查看整条线路**。返回列表时会恢复原筛选和浏览位置。键盘可用 `/` 搜索，`Esc` 关闭详情或退出线路查看。
- **批量处理**　选中后可直接生成订阅。批量命名、测试并打标签、检测撞 IP 和删除等操作收在 **批量操作** 中。跨页或切换筛选时会保留已选节点，请注意本页外的选中数量。

## 从节点池生成订阅

1. 打开 **节点池 → 导入节点**，每行粘贴一条分享链接。支持 VLESS、VMess、Trojan、Shadowsocks、Hysteria2、TUIC 和 AnyTLS。
2. 展开 **批量操作**，可用 **测试并打标签** 补充地区、协议和网络类型，或先用 **批量命名** 预览名称。归属查询会向第三方查询服务发送节点的公网 IP。
3. 勾选节点并点 **生成订阅**。也可以在 **订阅管理** 新建按标签或全部节点的订阅。按标签订阅匹配任一所选标签。
4. 复制对应客户端的地址，添加到订阅分组或远程配置中。Clash / Mihomo 只会收到可转换的节点。

![旧版节点池中选中同一台东京中继的两个入口，分别连接台北和洛杉矶出口](https://github.com/DmLeaves/RXControl/releases/download/v1.0.0/node-pool.png)

*本文截图使用早期版本的示例数据。节点离线时仍在订阅中，删除后随客户端下次更新移除。自动删除默认关闭。*

<details>
<summary>查看订阅卡片、三种客户端链接和 WireGuard 扫码入口</summary>

![指定节点、按标签、全部节点和中转订阅](https://github.com/DmLeaves/RXControl/releases/download/v1.0.0/subscriptions.png)

</details>

## 节点副本

从 RXControl v1.1.0 和 [Rx-ui v1.6.0](https://github.com/DmLeaves/Rx-ui/releases/tag/v1.6.0) 开始，已登记的无面板中继支持复制 Hysteria2、VLESS、AnyTLS 和 TUIC 入口。副本共用原入口的 IP、端口、落地和 sing-box 进程。

**已有中继如何升级**

先按[安装与更新](#安装与更新)升级 RXControl。备份每台中继的 `/etc/rxui-core`，然后在中继上以 root 执行一次下方命令。使用自定义目录时请沿用原来的 `RXUI_CORE_DIR`。升级会短暂重启共享内核，保留原端口和凭据，无需再次填写登记令牌。落地服务器无需操作。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/DmLeaves/Rx-ui/main/install-core.sh) --upgrade
```

**创建一份限额订阅**

1. 等待中继完成同步，在 **节点池** 点对应入口名称，再点 **复制节点**。可一次创建 1–20 个副本，每个入口最多 200 个。
2. 选择仅下载、仅上传、双向合计或不限量，设置到期时间和重置周期。每日、每月按 UTC 零点重置，自定义按设定的天数计算。修改重置周期会清零已用流量。
3. 在副本上点 **单独订阅**。待状态显示 **已启用** 后，将订阅地址导入客户端。单副本订阅提供用量、额度和有效期信息，显示方式取决于客户端。
4. 点 **流量设置** 可调整额度、暂停、恢复或手动重置。删除原入口会同时删除关联副本。

副本只能通过指定节点订阅分享，全部节点和按标签订阅不会自动收录。请勿把原入口凭据发给限额用户。中继约每 3 秒采样一次，面板断连时继续执行已同步的规则。采样和配置生效存在延迟，实际流量可能超过设置值。变更有效用户时，共享内核短暂重启，其他连接可能需要重连。

## 为中继添加落地

首次部署时，打开 **节点设置 → 生成 Rx-ui 无面板部署命令 → 链式代理部署**。有现成的 AnyTLS 等节点时，选 **粘贴落地链接**，填入一条节点分享链接，选择入口协议和目标订阅。在中继服务器执行生成的命令，登记后点 **刷新并查看订阅**。外部落地的凭据由控制端和中继保存，订阅只提供入口。

| 节点详情中的操作 | 用途 | 在哪里执行 |
| --- | --- | --- |
| **+ 落地** | 同一台中继新增一条独立线路 | 在原中继执行新命令，并放行新增端口 |
| **换落地** | 替换当前链的外部出口，保留订阅地址 | 在面板保存，等待该链的入口同步 |
| **+ 入口** | 另一台中继使用同一落地 | 在新服务器执行命令 |
| **+ 协议** | 在已有自建落地上增加一个协议，保留原端口和凭据 | 在原落地服务器执行命令 |
| **切换落地** | 只更换当前中继及其副本使用的自建出口 | 在面板确认，等待中继同步 |

同一台无面板中继的多个入口共用一个 sing-box 进程和一个同步任务。增量部署时会短暂重启，已有入口保留端口和凭据。命令中的登记令牌有效期为 24 小时，已部署的线路不会因此到期。

<details>
<summary>查看粘贴落地链接和选择订阅的界面</summary>

![在 RXControl 中为原有订阅追加外部落地](https://github.com/DmLeaves/RXControl/releases/download/v1.0.0/add-exit.png)

</details>

## 给已有落地增加 TCP 端口

从 RXControl v1.2.0 开始，可在同一台无面板落地上同时保留 Hysteria2 和 VLESS，让不同中继各自选择协议。

1. 在 **节点池** 点原落地名称，再点 **+ 协议**。默认使用 VLESS + REALITY（原生 TCP + Vision），也可选 AnyTLS、Hysteria2 或 TUIC。
2. 在原落地服务器执行生成的命令。默认从 20001–65535 中选择空闲端口。按协议放行 TCP 或 UDP，有端口映射时填写本机和公网端口。所有协议共用一个 sing-box，重启时连接会短暂中断。
3. 等脚本提示追加成功，再点 **检查落地登记**。如果已登记但启动失败，请先排查端口和服务日志，在令牌有效期内重跑同一条命令。
4. 打开需要改用 TCP 的中继详情，点 **切换落地**，选择新增的 VLESS 并确认。中继同步后生效，入口凭据、订阅地址和副本已用流量保留。其他中继仍使用原落地。要切回时重新选择原落地即可。

新增协议作为独立节点登记，全量订阅和匹配标签的订阅可能收录它。只想分发中继入口时，请使用指定节点订阅。

## 可选中转与 WireGuard

需要把 HTTP CONNECT 或 SOCKS5 上游合并成订阅时，在 `/etc/rxcontrol.env` 配置直达中转机的公网地址。放行相应 UDP 端口并重启服务。只使用 Hysteria2 时可省略第二行。

```ini
RXCONTROL_RELAY_ADDR=relay.example.com:35443
RXCONTROL_WG_ADDR=relay.example.com:35444
```

在 **订阅管理 → 中转订阅** 每行输入 `账号:密码@主机:端口` 或 `主机:端口:账号:密码`，每批最多 500 条。默认有效期 60 分钟，也可选择无限期。手机可从订阅卡片打开 **WireGuard 扫码**，选择具体线路。中转仅转发 TCP，WireGuard 另支持内置 DNS 查询。

> 中转线路会进入节点池，可能被「全部节点」或匹配标签的订阅收录。需要限制分享范围时请使用指定节点订阅。订阅地址、二维码和安装命令均含凭据，请勿公开。

## 维护

| 操作 | 命令 |
| --- | --- |
| 查看服务状态、最近日志 | `sudo systemctl status rxcontrol`、`sudo journalctl -u rxcontrol -n 50` |
| 查看管理员绑定与锁定状态 | `sudo rxcontrol status` |
| 连续输错 10 次后解锁 | `sudo rxcontrol unlock` |
| 丢失验证器后重新绑定 | `sudo rxcontrol reset-auth`，确认后重新获取绑定码 |
| 查看安装版本 | `cat /opt/rxcontrol/VERSION` |

订阅地址泄露时，点 **重置链接** 使旧地址失效。已经导入的节点凭据仍可使用，必要时请同时轮换节点凭据。请保护数据库、密钥和备份。
