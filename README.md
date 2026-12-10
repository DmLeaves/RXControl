# RXControl

RXControl 是一个自托管的代理节点管理后台。批量导入分享链接后，可以用标签分类，并为不同客户端生成可撤销的订阅地址。

## 启动

使用 Go 1.22 或更新版本启动 RXControl。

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
3. 提交验证器显示的 6 位动态码，完成浏览器绑定。之后登录时，后台会核验绑定的浏览器指纹和动态码。

浏览器指纹用于识别已绑定的浏览器，依赖该浏览器保存的设备标识和稳定特征。请使用同一个浏览器配置文件和后台地址登录。换浏览器或清除站点数据后，可在服务器终端重置，再绑定浏览器和验证器。

登录后可以在侧栏选择「添加备用验证器」，用当前验证器生成的新验证码确认，再用第二台手机扫码或复制密钥手动导入。两台验证器使用同一份密钥，后台仍通过已绑定的浏览器登录。

验证码连续输错 10 次后，登录入口会锁定。已绑定的浏览器或持有效绑定密钥的浏览器会计入错误次数。验证成功会清零计数，重启服务会保留锁定状态。已有会话和订阅继续有效。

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

1. 在「节点池」中粘贴分享链接，每行一个。支持 VLESS、VMess、Trojan、Shadowsocks、Hysteria2、TUIC 和 AnyTLS。导入时可批量添加标签，之后也可以编辑单个节点的名称和标签。
2. 创建订阅时，可以选中一部分节点，也可以订阅全部节点或按标签订阅。按标签订阅包含所有匹配任一所选标签的节点，标签或节点变更会随客户端下次更新生效。
3. 在订阅管理里复制对应客户端的链接。小火箭在首页点 **+**，选择 **Subscribe（订阅）** 后粘贴。v2rayN 在订阅分组中添加链接并更新。使用 Mihomo 内核的 Clash 客户端可用 **Clash 链接**添加远程配置。

在节点池勾选节点后，可以用「批量命名」按标签预览并更新名称。例如标签为「香港」「备用」的节点会命名为 `香港-备用-01`，同组按导入顺序编号，无标签节点会跳过。已有订阅会在客户端下次更新时显示新名称。

每条订阅都可生成小火箭、Clash 和 v2rayN 链接，共用同一个节点范围。小火箭和 v2rayN 订阅返回 Base64 编码的分享链接列表。Clash 订阅返回可直接导入的 YAML，节点列表会标记可转换的链接。各客户端仍需支持对应的协议和传输参数。

订阅地址自带访问令牌，持有地址的人可以读取订阅中的节点凭据。发错地址时，可以重新生成令牌使旧地址失效。

## 配置

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `RXCONTROL_ADDR` | `127.0.0.1:8080` | HTTP 监听地址 |
| `RXCONTROL_DATA_DIR` | `./data` | SQLite 数据目录，保存节点、订阅和管理员绑定信息 |
| `RXCONTROL_PUBLIC_URL` | 当前访问地址 | 订阅链接的公开访问地址，例如 `https://sub.example.com` |

需要从其他设备更新订阅时，订阅地址必须能从设备访问。通过反向代理对外服务时，可让 RXControl 继续监听本机端口，并将 `RXCONTROL_PUBLIC_URL` 设置为反向代理的 HTTPS 地址。备份时请保存数据目录。

使用 systemd 管理服务时，可以参考 [服务单元](deploy/rxcontrol.service)。示例使用 `rxcontrol` 系统账号、`/opt/rxcontrol/rxcontrol` 和 `/var/lib/rxcontrol`，可通过 `/etc/rxcontrol.env` 覆盖环境变量。

## 检查

```bash
go test ./...
go vet ./...
go build ./...
```

## 许可证

[MIT](LICENSE)
