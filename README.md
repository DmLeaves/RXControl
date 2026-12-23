# RXControl

RXControl 是一个自托管的代理节点管理后台。批量导入分享链接后，可以用标签分类，并为不同客户端生成可撤销的订阅地址。

## 启动

使用 Go 1.26 或更新版本启动 RXControl。

```bash
git clone https://github.com/DmLeaves/RXControl.git
cd RXControl
go run .
```

Linux 上可以构建一个包含网页和 SQLite 的可执行文件。

```bash
CGO_ENABLED=0 go build -trimpath -o rxcontrol .
./rxcontrol
```

在 systemd 服务器上安装后，任意目录都能运行 `rxcontrol`。

```bash
CGO_ENABLED=0 go build -trimpath -o rxcontrol .
sudo ./install.sh ./rxcontrol
rxcontrol
```

手动部署过的服务器可以运行 `sudo ./install.sh --register` 注册全局命令。全局的 `rxcontrol setup-code`、`rxcontrol status` 和 `rxcontrol unlock` 使用服务器的数据库。

## 绑定管理员

1. 首次启动后，在另一个终端运行 `./rxcontrol setup-code` 查看一次性绑定密钥。从源码运行时可用 `go run . setup-code`。启动服务和运行命令时应指向同一个 `RXCONTROL_DATA_DIR`。
2. 用准备绑定的浏览器打开 [本地后台](http://127.0.0.1:8080) 或部署的 HTTPS 后台，填入绑定密钥。出现二维码后，用 Google Authenticator、Aegis 等支持 TOTP 的验证器扫码。
3. 提交验证器显示的 6 位动态码。后台会记住当前浏览器的特征，并保留其他已验证的浏览器记录。

浏览器特征与访问 IP 经固定权重的嵌入层转换为向量。匹配度达到 90% 时会自动建立会话，75% 至不足 90% 时需要对应的有效会话 Cookie，低于 75% 或首次使用的浏览器需要输入验证码。验证码通过后会保存当次特征。更换 IP 只影响评分，主动退出登录后需输入验证码。

反向代理部署时，可设 `RXCONTROL_CLIENT_IP_HEADER=X-Real-IP`，并由连接回环地址的代理覆写该头为其可信来源的访客 IP。直接连接时使用连接的来源地址。回环连接未配置可信头时，评分省略 IP。

登录后可以在侧栏选择「添加备用验证器」，用当前验证器生成的新验证码确认，再用第二台手机扫码或复制密钥手动导入。两台验证器使用同一份密钥。

验证码连续输错 10 次后，登录入口会锁定。验证成功会清零计数，重启服务会保留锁定状态。已有会话和订阅继续有效。

在项目根目录运行 `./manage.sh` 可打开管理菜单。也可以直接运行下列命令。

```bash
./manage.sh status
./manage.sh unlock
./manage.sh setup-code
./manage.sh reset-auth
```

重置时会更新验证器密钥，并注销已绑定的浏览器及其会话。重新绑定后可继续管理已有的节点和订阅。

如果服务器上的后台只监听本机端口，可通过 SSH 转发访问。建立连接后，在自己的浏览器打开 [http://127.0.0.1:8080](http://127.0.0.1:8080)。

```bash
ssh -N -L 8080:127.0.0.1:8080 user@your-server
```

## 管理节点和订阅

点击节点池上方的状态统计即可筛选，数量始终按整个节点池计算。搜索框支持用空格组合名称、地址、协议、标签和归属关键词。可进一步按标签、协议和 Clash 兼容性缩小范围，按名称、延迟或连续离线时间排序。没有检测值的记录排在相应排序末尾。「刷新状态」读取后台已有检测结果，页面上方显示读取时间。

表头复选框只控制当前页。选中节点后可点「全选匹配的 N 项」跨页选择，切换筛选不会自动取消已选节点。批量命名、测试和订阅均作用于全部已选项，提交前请留意「本页外」的数量。手机上可展开「筛选」和「批量操作」查看相关选项。编辑订阅时也能搜索节点，「全选结果」和「取消结果」仅改变当前搜索结果。

1. 在「节点池」中粘贴分享链接，每行一个。支持 VLESS、VMess、Trojan、Shadowsocks、Hysteria2、TUIC 和 AnyTLS。导入时可批量添加标签，之后也可以编辑单个节点的名称和标签。
2. 创建订阅时，可以选中一部分节点，也可以订阅全部节点或按标签订阅。按标签订阅包含所有匹配任一所选标签的节点，标签或节点变更会随客户端下次更新生效。
3. 在订阅管理里复制对应客户端的链接。小火箭在首页点 **+**，选择 **Subscribe（订阅）** 后粘贴。v2rayN 在订阅分组中添加链接并更新。使用 Mihomo 内核的 Clash 客户端可用 **Clash 链接**添加远程配置。

在节点池勾选节点后，可以用「批量命名」预览并更新名称。默认按地区、协议和编号生成 `US-VLESS-01`。可以切换预设，或调整地区、线路类型、协议、手动标签和全部标签的取用顺序，并自定义前缀、分隔符和编号。缺少的字段会省略，所选字段都没有值的节点会跳过。关闭编号后，遇到重名才追加编号。已有订阅会在客户端下次更新时显示新名称。

无标签的新节点会自动带上「待测试」。点「测试并打标签」可测试所选节点，未选时测试所有带「待测试」标签的节点。自动标签使用 `US`、`CA` 等国家或地区代码、`VLESS` 等协议名以及适用的网络标签，手动标签会保留。按标签订阅会随标签更新变化。

测试分别核对 ASN 所有者和企业。两栏都是 ISP 或 IDC 时，分别使用 `双ISP` 或 `双IDC`。只有一栏属于某一类时，使用 `单ISP` 或 `单IDC`，混合时两者都有。节点的「归属详情」可查看两栏各自的名称与类型。资料完整后移除「待测试」，暂缺分类时保留以便重试。

归属查询只发送解析后经检查的公网 IP。分类来源为 IPIP.la，地区代码可用 IPQuery 补充。[IPIP.la 查询](https://ipip.la/) · [IPQuery 数据字段](https://ipquery.io/developers/)

每条订阅都可生成小火箭、Clash 和 v2rayN 链接，共用同一个节点范围。小火箭和 v2rayN 订阅返回 Base64 编码的分享链接列表。Clash 订阅返回可直接导入的 YAML，节点列表会标记可转换的链接。各客户端仍需支持对应的协议和传输参数。

订阅地址自带访问令牌，持有地址的人可以读取订阅中的节点凭据。发错地址时，可以重新生成令牌使旧地址失效。

## 临时中转订阅

在「订阅管理 → 临时中转」粘贴 1–12 条代理，每行一条。支持混用 `账号:密码@主机:端口` 和 `主机:端口:账号:密码`。默认逐条尝试 SOCKS5 和 HTTP CONNECT，经上游向 `example.com:443` 建立 TCP 隧道后立即关闭。此步骤可能消耗供应商配额或开始会话计时，目标被上游限制时也可能检测失败。可以手动指定一种协议。

```text
proxy.example.com:1111:account-a:password-a
account-b:password-b@proxy.example.com:1111
[2001:db8::1]:1080:account-c:password-c
```

检测通过的线路按原顺序编号，合并成一份订阅。相同主机、端口、账号和密码的记录只保留一条。密码可含冒号，IPv6 地址需要方括号。修正检测失败的行后可直接追加到同一份订阅。也可以随时在订阅卡片点「追加线路」，然后在客户端刷新原订阅地址。临时线路独立于普通节点池，不会被「全部节点」订阅收录。

- 服务默认关闭。使用 systemd 时，在 `/etc/rxcontrol.env` 设置 `RXCONTROL_RELAY_ADDR=relay.example.com:35443`，将示例域名换成能直达 RXControl 服务器的域名或公网 IP，放通对应 UDP 端口，执行 `sudo systemctl restart rxcontrol`。此端口独立于面板 HTTPS 反代，所有中转线路共用一个监听器。
- 客户端通过 Hysteria2（QUIC/UDP）连接 RXControl 内置的 Hysteria2 核心。仅转发 TCP，按线路密钥选择上游，连接失败时不会回退直连。服务首次启用时生成自签证书，订阅携带 SHA-256 指纹，请使用支持校验指纹的客户端。
- 有效期默认 60 分钟，可设为 1–10080 分钟。追加线路沿用原到期时间。删除或到期会吊销线路密钥并关闭现有隧道，过期数据每 15 秒清理一次。「重置链接」只撤销旧订阅地址，已导入的线路仍然有效。
- 请通过 HTTPS 或本机访问面板。上游认证为明文，使用可信代理。订阅不含上游账号密码。为支持重启恢复，上游凭据以明文保存在 SQLite 中，请妥善保护数据目录、`relay.pem` 和备份。

### 手机 WireGuard 扫码

在 `/etc/rxcontrol.env` 中同时配置两个不同的 UDP 端口，替换示例域名后放通端口并执行 `sudo systemctl restart rxcontrol`。使用内置的用户态 WireGuard，无需 root、系统 TUN 设备或额外的 sing-box 进程。

```ini
RXCONTROL_RELAY_ADDR=relay.example.com:35443
RXCONTROL_WG_ADDR=relay.example.com:35444
```

打开临时订阅卡片上的「WireGuard 扫码」，选择要使用的线路。手机打开 WireGuard，点「＋ → 扫描二维码」，也可以下载 `.conf` 导入。多条线路共享一个 UDP 监听端口，每条线路使用独立的密钥和内网地址。首次查看时生成，重复查看或重启后保持不变。每份配置限一台设备同时使用。

手机流量进入 WireGuard 后，TCP 连接走所选上游，DNS 由同一上游访问 Cloudflare DoH。其他 UDP 不转发。删除订阅或到期会同时撤销对应的 WireGuard 配置，重置订阅链接不会撤销。只有登录后的管理员能查看二维码及配置，公开订阅不包含 WireGuard 私钥。请保护二维码、配置文件、SQLite 数据库和数据目录下的 `wireguard.key`。

## 外部节点注册

在后台「节点设置 → 生成 Rx-ui 无面板部署命令」中选择协议和启动方式，按需填写 SNI、端口等参数，再复制命令或下载脚本。命令会附带独立签发的 24 小时登记令牌。以 root 在节点服务器运行，启动后的节点会登记到当前 RXControl。命令与下载文件均包含令牌。

选择 VLESS + REALITY 时，可以点 SNI 旁的「随机」填入一个候选域名，再点可换一个，也可以手动修改。生成的命令会通过 `--sni` 传给安装脚本。

若勾选「链式代理部署（生成中间节点 + 落地节点命令）」，后台会同时生成一条中间节点命令和一条落地节点命令，并自动绑定同一个链编号（`--chain-id`）。两条命令在对应服务器上执行的先后顺序不限：两端各自向 RXControl 登记一个节点，中间节点会自动从 RXControl 同步配对落地节点的出站配置并建立 `客户端 → 中间节点 → 落地节点` 的链式转发，节点池中也会将配对的两个节点以链式代理拓扑形式分组展示。

在后台「节点设置」生成注册令牌，将令牌交给需要上报节点的服务。上报端可以通过已有的 HTTPS 后台域名调用 `POST /api/nodes/register`。每次上报一条分享链接，使用 `Authorization: Bearer` 请求头提供令牌。每个节点应持续使用同一个 `nodeId`，取值为 1–120 个字符，区分大小写。

```bash
curl --request POST 'https://sub.example.com/api/nodes/register' \
  --header "Authorization: Bearer ${RXCONTROL_REGISTRATION_TOKEN}" \
  --header 'Content-Type: application/json' \
  --data '{
    "nodeId": "edge-hk-01",
    "uri": "trojan://example-secret@edge.example.net:443?sni=edge.example.net#edge-hk-01",
    "tags": ["香港", "备用"]
  }'
```

同一 `nodeId` 再次上报会更新原有节点的连接信息并保留后台显示名称。省略 `tags` 会保留现有标签，发送空数组可清空。首次上报的链接若与一条现有手动节点完全相同，会直接绑定该记录。

新建节点返回 `201`，更新或绑定已有记录返回 `200`，响应包含节点库编号 `id` 和上报编号 `nodeId`。请求参数无效返回 `400`，令牌无效或已撤销返回 `401`，链接和已有节点冲突返回 `409`。从后台重新生成或撤销令牌后，旧令牌立即失效。

## 节点监测

在「节点设置」填写检测间隔和连续离线删除时长，单位为分钟。默认每轮结束 5 分钟后开始下一轮，自动删除默认为 0（关闭）。检测间隔设为 0 会暂停检测并清空离线计时。重新启动服务或保存检测设置时会发起新一轮检测。

检测从 RXControl 所在服务器发起。常见 TCP 节点检查端口可达性，直连 Hysteria2 和 TUIC 检查 QUIC/TLS 握手。内网地址、保留地址和当前无法探测的传输会标记为「无法检测」，不参与自动删除。

首次检测失败时开始离线计时，检测成功会清零。到达删除时长后，下一次检测仍失败才会删除。离线状态保留在订阅中，删除会从全部、按标签和指定节点的订阅移除该节点。客户端下次刷新原订阅地址时会收到更新。

订阅最后一个节点被删除时，v2rayN 会把空订阅视为更新失败，可能需要在客户端清理旧节点。[v2rayN 订阅更新逻辑](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/SubscriptionHandler.cs#L910)

## 配置

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `RXCONTROL_WG_ADDR` | 关闭 | WireGuard 入口公网地址和 UDP 端口，需启用临时中转 |
| `RXCONTROL_RELAY_ADDR` | 关闭 | 中转服务器公网地址和 UDP 端口 |
| `RXCONTROL_ADDR` | `127.0.0.1:8080` | HTTP 监听地址 |
| `RXCONTROL_DATA_DIR` | `./data` | SQLite 数据目录，保存节点、订阅和管理员绑定信息 |
| `RXCONTROL_PUBLIC_URL` | 当前访问地址 | 订阅链接的公开访问地址，例如 `https://sub.example.com` |

需要从其他设备更新订阅时，订阅地址必须能从设备访问。通过反向代理对外服务时，可让 RXControl 继续监听本机端口，并将 `RXCONTROL_PUBLIC_URL` 设置为反向代理的 HTTPS 地址。备份时请保存数据目录。

使用 systemd 管理服务时，可以参考 [服务单元](deploy/rxcontrol.service)。示例使用 `rxcontrol` 系统账号、`/opt/rxcontrol/rxcontrol` 和 `/var/lib/rxcontrol`，可通过 `/etc/rxcontrol.env` 覆盖环境变量。

## 检查

离线网页回归需要 Python 3.10+、Playwright 和 Chromium。运行 `python tests/workspace_ui.py` 会在浏览器中拦截全部请求并使用模拟数据，覆盖 320–1360 像素宽度、状态与组合筛选、跨页选择、订阅提交和加载失败重试，无需启动 Go 服务。使用已安装的 Chrome 时可将环境变量 `UI_CHROMIUM_CHANNEL` 设为 `chrome`。

```bash
go test ./...
go vet ./...
go build ./...
```

## 许可证

[MIT](LICENSE)
