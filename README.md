# RXControl

自托管的节点池和订阅管理面板。导入节点分享链接，按标签或手动选择生成订阅，供 v2rayN、Shadowrocket（小火箭）和 Clash / Mihomo 使用。

[下载最新版](https://github.com/DmLeaves/RXControl/releases/latest) · [历史版本](https://github.com/DmLeaves/RXControl/releases) · [配套节点工具 Rx-ui](https://github.com/DmLeaves/Rx-ui)

本仓库仅用于程序分发和版本更新。安装包、更新清单和校验文件在 **Releases** 中发布。当前版本不在此提供项目源码。

## 功能

- **节点池**  支持批量导入、标签筛选、归属查询、批量命名和定期检测。
- **订阅管理**  可选择全部节点、指定节点或按标签自动更新。每份订阅可分别复制三种客户端链接。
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

## 从节点池生成订阅

1. 打开 **节点池 → 导入节点**，每行粘贴一条分享链接。支持 VLESS、VMess、Trojan、Shadowsocks、Hysteria2、TUIC 和 AnyTLS。
2. 可用 **测试并打标签** 补充地区、协议和网络类型，或先用 **批量命名** 预览名称。归属查询会向第三方查询服务发送节点的公网 IP。
3. 勾选节点并点 **生成订阅**。也可以在 **订阅管理** 新建按标签或全部节点的订阅。按标签订阅匹配任一所选标签。
4. 复制对应客户端的地址，添加到订阅分组或远程配置中。Clash / Mihomo 只会收到可转换的节点。

![节点池中选中同一台东京中继的两个入口，分别连接台北和洛杉矶出口](https://github.com/DmLeaves/RXControl/releases/download/v1.0.0/node-pool.png)

*本文截图均使用示例数据。节点离线时仍在订阅中，删除后随客户端下次更新移除。自动删除默认关闭。*

<details>
<summary>查看订阅卡片、三种客户端链接和 WireGuard 扫码入口</summary>

![指定节点、按标签、全部节点和中转订阅](https://github.com/DmLeaves/RXControl/releases/download/v1.0.0/subscriptions.png)

</details>

## 为中继添加落地

首次部署时，打开 **节点设置 → 生成 Rx-ui 无面板部署命令 → 链式代理部署**。有现成的 AnyTLS 等节点时，选 **粘贴落地链接**，填入一条节点分享链接，选择入口协议和目标订阅。在中继服务器执行生成的命令，登记后点 **刷新并查看订阅**。外部落地的凭据由控制端和中继保存，订阅只提供入口。

| 节点池操作 | 用途 | 在哪里执行 |
| --- | --- | --- |
| **+ 落地** | 同一台中继新增一条独立线路 | 在原中继执行新命令，并放行新增端口 |
| **换落地** | 替换当前链的外部出口，保留订阅地址 | 在面板保存，等待该链的入口同步 |
| **+ 入口** | 另一台中继使用同一落地 | 在新服务器执行命令 |

同一台无面板中继的多个入口共用一个 sing-box 进程和一个同步任务。增量部署时会短暂重启，已有入口保留端口和凭据。命令中的登记令牌有效期为 24 小时，已部署的线路不会因此到期。

<details>
<summary>查看粘贴落地链接和选择订阅的界面</summary>

![在 RXControl 中为原有订阅追加外部落地](https://github.com/DmLeaves/RXControl/releases/download/v1.0.0/add-exit.png)

</details>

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
