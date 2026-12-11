# 三节点统一 CA 部署验证（2026-12-11）

A（39.97.46.27）、B（180.76.140.113）、C（sgate.xnbnb.com）已统一为保留的 12 月 9 日 CA 私钥签发的独立节点证书，服务端构建时间为 `2026-12-11T09:34:01Z`。

原 CA 公钥证书为 X.509 v1，缺少 CA 约束。本次保留签名私钥和公钥，用同一私钥重新生成带 `CA:TRUE`、`keyCertSign` 等扩展的 v3 CA 证书。原 CA 文件保留，后续应使用此次修正后的公钥证书；安装包中的私钥与 12 月 9 日原私钥逐字节一致。

统一 CA SHA-256 指纹：

```text
CF:92:7C:04:78:4C:50:B2:77:1D:70:03:8B:4C:F2:C1:00:9D:C8:7F:9C:B3:FA:B1:BB:00:85:AA:C4:EC:E4:86
```

| 节点 | DNS SAN | VPN IP | 当前连接 |
|---|---|---|---|
| A | server-a | 10.77.1.1 | 主动 QUIC 连接 B，1 条连接 |
| B | server-b | 10.77.2.1 | 接收 A、C，各 1 条连接 |
| C | server-c | 10.77.3.1 | 主动 TCP 连接 B，1 条连接 |

节点证书分别使用新生成的 ECDSA P-256 私钥，有效期至 2027-12-11，支持 `serverAuth` 和 `clientAuth`。三端运行配置为：

- `vpn-mesh-ca = /opt/soft/sgate/conf/mesh-unified/ca.pem`
- `vpn-mesh-cert = /opt/soft/sgate/conf/mesh-unified/node.pem`
- `vpn-mesh-key = /opt/soft/sgate/conf/mesh-unified/node.key`

供后续本机签发的统一 CA 公钥和私钥位于各端 `conf/mesh-authority/ca.pem`、`conf/mesh-authority/ca.key`。目录权限 `0700`，私钥 `0600`。原来的账号、接入 KEY、成员授权、节点地址段、中继设置和机器默认路由均保持不变。

## 迁移和互通验证

先部署旧、新 CA 的过渡信任包，再逐台切换节点证书，最后将运行信任收敛为单个统一 CA。配置写入最初将 B 的新增 CA 参数放在了 `service { ... }` 块外，导致启动校验失败；已修正写入规则并恢复，后续证书切换均通过配置检查。三端完整回滚备份均位于 `/opt/soft/sgate-backups/20261211-ca-rollover/before.tgz`。

最终 A→B、B→A、B→C、C→B、A→C、C→A 各发送 4 个 ICMP 包，总计 24/24 收到，全部零丢包。A↔C 通过 B 两跳转发，三端拓扑均显示三个节点可达，直接链路没有重复连接。新证书通过严格证书链、节点 DNS SAN 和双向 TLS 用途校验；旧测试节点证书已无法通过当前运行 CA 信任验证。此次未逐一强制切换 UDP/WSS，验证范围为当时实际建立的 QUIC/TCP 链路及跨节点中继。

在 C 上调用统一 CA 签发接口，签发临时 `server-enrollment-check` 证书并校验证书链、SAN、双向 TLS 用途和私钥配对。接口没有返回私钥内容，生成没有保存或改变运行配置。临时证书在验证后已清理。前端实际页面确认生成弹窗默认选中「使用统一 CA 签发节点证书」，检查后关闭，未保存配置。

## 专用安装包

本次 Ubuntu amd64 专用包：`artifacts/deployment-20261211-ca-rollover/package/sgate-1.5.6-ubuntu-amd64-private-mesh-ca.tar.gz`。

SHA-256：`4b22e870ed0d4e66554bd4041f1580dff0d8c88af76d85db3de1cbd61349ecb1`。

包文件权限为 `0600`，包含 `samples/mesh-authority/ca.pem` 和签名私钥 `ca.key`。实际解包并执行服务端、客户端的暂存安装均通过：服务端安装 CA 私钥为 `0600`，新配置默认信任统一 CA，节点证书与私钥路径留空，要求先生成独立节点身份；客户端单独安装不安装 CA 签名私钥。升级保留已有配置和整个 CA 目录，不覆盖自定义文件。

后续专用打包输入使用 `artifacts/deployment-20261211-ca-rollover/authority/`，其中 `mesh-ca.pem` 为修正后的统一 CA 公钥，`mesh-ca-private.key` 与原保留私钥一致。不要将原 v1 CA 公钥重新放入包中。

此包持有者可为该信任域签发任意节点证书，应按 CA 私钥保密。真实私钥仅保存于本地被 Git 忽略的部署产物及已授权的三个服务器，没有加入公开源码。

管理模块完整 Go 回归、前端 176 项测试、安装脚本 11 项及打包脚本 7 项测试通过。详细机器可读记录见本地 `artifacts/deployment-20261211-ca-rollover/verification-results.json`。
