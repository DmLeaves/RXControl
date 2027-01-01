# RXControl

自托管的节点池和订阅管理面板。导入节点分享链接，按标签或手动选择生成订阅，供 v2rayN、Shadowrocket（小火箭）和 Clash / Mihomo 使用。

[下载最新版](https://github.com/DmLeaves/RXControl/releases/latest) · [历史版本](https://github.com/DmLeaves/RXControl/releases) · [配套节点工具 Rx-ui](https://github.com/DmLeaves/Rx-ui)

本仓库仅用于程序分发和版本更新。安装包、更新清单和校验文件在 **Releases** 中发布。当前版本不在此提供项目源码。

## 功能

- **节点池**  支持批量导入、标签筛选、归属查询、批量命名和定期检测。
- **订阅管理**  可选择全部节点、指定节点或按标签自动更新。每份订阅可分别复制三种客户端链接。
- **链式代理**  可导入第三方落地链接，或用 Rx-ui 自建两端。同一台无面板中继可用一个 sing-box 进程连接多个落地。
- **中转订阅**  支持批量添加 HTTP CONNECT 和 SOCKS5 上游，可选 Hysteria2 和 WireGuard 入口。
