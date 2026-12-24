# sgate

**TCP 端口代理 · IPv4 VPN · 跨地域服务节点组网**

[English](README.en.md) · [官网](https://sgate.cc/) · [发行版](https://github.com/fly-speed/sgate/releases/tag/v2.0.1) · [GitHub](https://github.com/fly-speed/sgate) · [Issues](https://github.com/fly-speed/sgate/issues) · [Apache-2.0](LICENSE)

sgate 是一套用 Go 编写的开源网络工具。你可以用它访问办公室里的一台开发机，让远程同事通过 VPN IP 互访，或把分布在不同云上的服务节点连成一个可路由的 IPv4 内网。客户端和服务端均提供 Web 管理界面。

| 需求 | 建议从这里开始 | 应用如何访问 |
| --- | --- | --- |
| 只开放 SSH、数据库或内部网站 | [TCP 代理](#proxy) | 连接一个映射端口，无需修改系统路由 |
| 多个应用需要访问同一私网，或两台电脑需要直连 | [客户端 VPN](#vpn) | 使用 VPN IP，由系统路由选择进入隧道的流量 |
| 分支机构、多云主机及其客户端需要互通 | [服务节点组网](#mesh) | 各站点使用独立子网，节点间直连或经授权中继 |

`sgate-client` 和 `sgate-server` 可以单独运行代理、同时运行代理与 VPN，或只运行 VPN。对应的 `vpn-mode` 分别是 `disabled`、`both`、`only`。新安装默认关闭 VPN。服务节点组网是服务端 VPN 的可选功能。

## 下载与安装 v2.0.1

按系统和处理器选择安装包，同时下载同一行的 SHA256 文件。将两个文件保存在同一目录，校验通过后再解压。

| 平台 | 架构 | 安装包 | 校验文件 |
| --- | --- | --- | --- |
| Ubuntu · 客户端与服务端 | Intel / AMD x64 | [amd64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-amd64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-amd64.tar.gz.sha256) |
| Ubuntu · 客户端与服务端 | ARM64 | [arm64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-arm64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-arm64.tar.gz.sha256) |
| macOS · 客户端与服务端 | Intel Mac | [amd64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-amd64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-amd64.tar.gz.sha256) |
| macOS · 客户端与服务端 | Apple Silicon | [arm64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-arm64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-arm64.tar.gz.sha256) |
| Windows · 仅客户端 | Intel / AMD x64 | [amd64.zip](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-amd64.zip) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-amd64.zip.sha256) |
| Windows · 仅客户端 | ARM64 | [arm64.zip](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-arm64.zip) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-arm64.zip.sha256) |

[SHA256SUMS](https://github.com/fly-speed/sgate/releases/download/v2.0.1/SHA256SUMS) · [发行说明](https://github.com/fly-speed/sgate/releases/tag/v2.0.1) · [安装与首次登录](https://sgate.cc/docs.html#install)

在下载目录运行以下命令。示例使用 Ubuntu x64 或 Apple Silicon，其他架构请把第一行改为实际文件名。安装需要 Bash 和 OpenSSL。

**Ubuntu**

```sh
file=sgate-2.0.1-ubuntu-amd64.tar.gz
sha256sum -c "$file.sha256" &&
  tar -xzf "$file" &&
  cd "${file%.tar.gz}" &&
  PREFIX="$HOME/.local/sgate" ./install.sh all
```

**macOS**

```sh
file=sgate-2.0.1-macos-arm64.tar.gz
shasum -a 256 -c "$file.sha256" &&
  tar -xzf "$file" &&
  cd "${file%.tar.gz}" &&
  PREFIX="$HOME/.local/sgate" ./install.sh all
```

默认在 `~/.local/sgate` 安装两端。只装一端时，将 `all` 改成 `client` 或 `server`。系统级安装可把最后一行换成 `sudo ./install.sh all`，默认路径为 `/opt/soft/sgate`。安装时生成本机密钥，升级保留已有配置和密钥，服务需手动启动。

**Windows**

在下载目录打开 PowerShell。ARM64 设备请将文件名中的 `amd64` 改为 `arm64`。校验失败时停止安装，重新下载。

```powershell
$file = "sgate-client-2.0.1-windows-amd64.zip"
$expected = ((Get-Content "$file.sha256" -Raw) -split '\s+')[0]
if ((Get-FileHash $file -Algorithm SHA256).Hash -ne $expected) {
    throw "SHA256 mismatch"
}
"SHA256 OK"
```

看到 `SHA256 OK` 后，将 ZIP 解压到新的个人目录。打开解压后的客户端文件夹，首次运行 `install.cmd` 初始化本机密钥，再打开 `bin\sgate-control.exe`。启用 VPN 需要管理员权限。请保留同目录的 `wintun.dll`，并通过管理页导入服务端配置或设置匹配的凭据。

> **首次启动前**，检查 `conf/sgate-server.cf` 中的 `app_cpu_affinity` 和 `app_timer_slack_us`。2.0.1 模板启用了 Linux 专用设置。macOS 请分别设为 `-1` 和 `0`。Linux 上没有可用的逻辑 CPU 2 时，也应将 CPU 绑定设为 `-1`。检查管理端口的监听范围，模板中的 `0.0.0.0` 会监听所有 IPv4 接口。

<a id="proxy"></a>
## 在本机配置 TCP 端口代理

**正向代理**由客户端监听端口，服务端连接目标。**反向代理**由服务端监听，客户端通过已建立的隧道连接内网目标，适合内网机器无法接受公网入站连接的场景。反向映射需要服务端账号授权，客户端也需在相应映射上启用 `allow_reverse`。参见[反向代理账号示例](samples/sgate-reverse-accounts.json)。

![TCP 端口映射与 VPN 路由的数据路径](docs/images/sgate-paths.svg)

下面的示例只用本机回环地址、Python 3 和两个 sgate 进程。无需启用 VPN。使用新安装目录，并确保示例端口空闲。

```text
curl → 127.0.0.1:19000 → sgate-client → WS :18081/tunnel → sgate-server → 127.0.0.1:18080
```

### 1. 配置两端

在安装目录下编辑以下文件，替换表中各项的值。两端的 `password` 设为相同的自选强密码。同一安装目录可以共用 `conf/sgate.key`，分开安装时需安全同步代理密钥。

| 文件 | 配置项 | 本机示例值 |
| --- | --- | --- |
| `conf/sgate-server.cf` | `master_service` | `127.0.0.1\|18081` |
| 同上 | `target`、`allowed-targets` | 两项均设为 `127.0.0.1:18080` |
| `conf/sgate-client.cf` | `master_service` | `127.0.0.1\|19000` |
| 同上 | `admin_listen` | `127.0.0.1:19081` |

新装的 `conf/sgate-proxies.json` 是空数组。将它改为以下内容。已有映射时请追加对象，保留其他条目。

```json
[
  {
    "listen": "127.0.0.1:19000",
    "server": "ws://127.0.0.1:18081/tunnel",
    "addr": "127.0.0.1:18080"
  }
]
```

`listen` 是应用连接的本地地址，`server` 是隧道入口，`addr` 从服务端所在网络解析和访问。可以为不同目标添加多条映射。跨主机部署时配置受信任的 TLS 证书，使用 WSS 或 QUIC，并将 `allowed-targets` 限制在所需目标。

### 2. 启动并验证

在三个终端分别运行以下三组命令。前台进程可用 Ctrl+C 停止。

```sh
# 1
demo=$(mktemp -d)
printf 'sgate OK\n' > "$demo/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$demo"

# 2
cd "$HOME/.local/sgate"
./sbin/sgate-server -alone -f "$PWD/conf/sgate-server.cf"

# 3
cd "$HOME/.local/sgate"
./sbin/sgate-client -alone -f "$PWD/conf/sgate-client.cf"
```

另开终端运行以下命令。返回 `sgate OK` 表示请求已经通过代理到达后端。

```sh
curl --noproxy '*' http://127.0.0.1:19000/
```

### 3. 打开 Web 管理界面

| 角色 | 本机示例 | 未改端口时的本机入口 | 首次初始化令牌 |
| --- | --- | --- | --- |
| 服务端 | http://127.0.0.1:18081/admin/ | http://127.0.0.1:8081/admin/ | `conf/admin-server-setup.token` |
| 客户端 | http://127.0.0.1:19081/ | http://127.0.0.1:9081/ | `conf/admin-client-setup.token` |

首次启动后，按各端日志提示读取令牌并分别创建管理员。Web 管理员、代理账号和 VPN 账号各自独立。服务端管理页面与代理共用监听端口。远程管理应限制来源并使用 HTTPS，反向代理需保留 `/admin/` 路径。[Nginx 配置指南](docs/web-admin-nginx.md)

<a id="vpn"></a>
## 使用 IPv4 VPN 让客户端互访

VPN 通过虚拟网卡转发 IPv4 流量。可只路由指定网段，也可配置互联网出口。启动前确认进程有创建虚拟网卡、管理路由和 DNS 的权限，并避免 VPN 网段与本地局域网重叠。

![一个 VPN 服务端为三台客户端分配虚拟地址并中转流量](docs/images/sgate-vpn-network.svg)

### 从服务端导出配置并在客户端导入

1. **服务端**打开「VPN 配置 → VPN 配置向导」，设置运行模式、监听、VPN 子网、共享密钥和证书。证书须包含客户端实际连接的域名或 IP。首次试用可在向导中生成临时测试证书。保存、应用并启动 VPN。
2. 在「VPN 账号」中为每台设备创建独立账号，点击「导出客户端配置」。填写外部可达地址，例如 `quic://vpn.example.com:8444/vpn`，选择网络和 P2P 设置。下载 `.sgate` 文件，另行保存导入码。**通过不同的安全渠道交付两者。**
3. **客户端**打开「VPN 配置 → VPN 服务器 → 导入客户端配置」，选择文件并输入导入码。导入只新增服务器。测试连接后，切换到该服务器并启动 VPN。也可在向导第二步导入并预览，或手动填写参数。
4. 在客户端「实时概览」确认已取得虚拟 IP，查看汇总、代理、VPN 和 P2P 四张流量图，在服务端「在线客户端」核对账号和连接时间。用「网络诊断」检查目标 VPN IP 的实际路径、协议、延迟和丢包率。

客户端可保存多台服务器，各自维护地址、子网、凭据和证书信任，一次连接一台。配置包默认固定服务端证书并严格校验。换证后需要核对新指纹或重新导入。服务端可搜索和禁用账号、限制中转，或单独断开在线客户端。

### 直连、TURN 和服务端中转

| 路径 | 何时使用 |
| --- | --- |
| VPN 服务端中转 | 跳过 P2P 步骤，或直连失败且策略允许中转 |
| P2P 直连 | 服务端允许客户端互访，客户端开启「优先直连」，ICE 找到可达路径 |
| TURN 中继 | 无法直接穿透 NAT 时，可通过已配置并可用的 TURN 服务转发 |

通常可以先留空 STUN/TURN 高级配置。STUN 帮助发现公网映射，TURN 提供中继，内置 TURN 默认关闭。强制仅用 TURN 时需要可用的 TURN 地址和凭据。服务端位于 NAT 后时，可用 `vpn-peer-advertise` 告知客户端外部发现地址和端口。[VPN 指南](docs/vpn.md) · [三种路径对比](docs/vpn-relay-comparison.md)

<a id="mesh"></a>
## 通过服务节点组网连接多个站点

例如，研发、办公和云上应用分别接入本地节点。各节点使用相同的整体 VPN 网段（如 `10.77.0.0/16`），并独占不重叠的子网。下图中实线是直连，虚线是一条可选的冗余链路。

```mermaid
flowchart LR
    A["A · 研发<br/>10.77.1.0/24"] --- B["B · 中继<br/>10.77.2.0/24"]
    B --- C["C · 中继<br/>10.77.3.0/24"]
    C --- D["D · 云上应用<br/>10.77.4.0/24"]
    A -.- C
```

1. **分配身份和地址。** 在「证书管理」中使用同一组网 CA 为每个节点签发独立证书。节点 ID 必须匹配证书 DNS SAN。各节点导入自己的证书、私钥和可信 CA，配置节点子网及本机 VPN IP，例如 C 使用 `10.77.3.1`。
2. **建立一条连接。** 以 C 主动连接 B 为例。B 在「允许对端接入」登记 C 的节点 ID 和实际出口 IPv4，签发独立 KEY。C 在「主动连接」填写 B 的节点 ID、B 的端点和该 KEY。保存并应用后，一条连接即可双向传输。双方都要主动拨号时，各自签发入站 KEY。
3. **授权中继。** 在 B、C 上开启中继，并在相应连接上授权使用中继。没有 A–C 直连时，D 可经 C、B 到达 A。只配置链路而没有相应授权，不能保证跨节点转发。
4. **验证路由。** 在「实时概览」的节点拓扑中查看实际选路和逐跳协议。存在可用且已授权的替代路径时，路由可根据链路质量调整，在故障后绕行。只有单一路径时，中间链路断开会导致下游不可达。

智能路由根据往返延迟和发送队列积压评估每一跳。QUIC 链路还会参考传输层判丢率和估算的可用带宽。持续的质量变化需经多次采样确认，以减少频繁换路。断链时可直接撤销失效路径。

组网证书用于节点互认，与客户端连接 VPN 时校验的服务端证书用途不同。生产部署应替换本机测试证书，将 CA 签名私钥保留在签发端。[组网配置与认证](docs/vpn-mesh.md)

## 端口与排查

以下为模板或向导中的常用端口。实际监听以运行配置为准，仅放行已启用的服务。

| 用途 | UDP | TCP |
| --- | --- | --- |
| 客户端接入 VPN | 8444 QUIC，8445 可选 DTLS | 8444 可选 TLS/TCP、WSS |
| P2P 地址发现与注册 | 8446 | — |
| 服务节点组网 | 8447 QUIC，8448 可选 DTLS | 8447 可选 TLS/TCP、WSS |
| 内置 TURN（可选） | 8449 | 8449 TCP，8450 TLS |

TURN 还需配置对外可达的 IP 并放行中继端口范围。QUIC 与原生 UDP/DTLS 不能占用同一个 UDP 端口。

- **代理端口没有监听** — 检查客户端映射列表、监听地址和日志。若连接被拒绝，先在服务端直接访问后端，再核对目标白名单。
- **证书校验失败** — 检查连接地址是否包含在证书 SAN 中，再核对 CA 或指纹。固定指纹仍需匹配地址。
- **能 ping，但服务不可用** — 检查应用绑定地址、目标端口和主机防火墙。Linux 服务节点可按来源节点和端口配置「允许 VPN 内网访问本机服务」。
- **直连速度不稳定** — 先确认拓扑是否绕行，再对照链路丢包、队列和协议。不同网络下 QUIC 与 TCP 的表现可能不同。

## 安装密钥与升级

发布包不携带私钥、共享密钥或统一 CA 签名密钥。Unix 首次安装需要 Bash 与 OpenSSL，在本机生成测试身份。Windows 安装器和便携包的 `install.cmd` 在本机生成共享密钥。不同安装不会自动互信，请通过客户端配置包或安全渠道配置匹配的凭据。升级保留旧密钥，曾随旧包分发的密钥应主动更换。[安全打包与验证](docs/secret-checks.md)

## 源码构建与文档

需要 Go 1.24 或更新版本及 Make。从源码构建时执行以下命令。

```sh
git clone https://github.com/fly-speed/sgate.git
cd sgate
make build
make test
```

如需自行生成 Ubuntu x64 安装包，运行 `./package/package-release.sh ubuntu amd64`，使用 `dist/` 中随包生成的校验文件。

首次通过 Make 构建或测试时，Bash 和 OpenSSL 会在本地生成测试证书及私钥。直接运行 Go 测试前请先执行 `make test-identities`。不同工作区的测试证书不互信，正式部署请替换本机生成的测试凭据。

`make build` 在 `bin/` 生成 `sgate-client`、`sgate-server` 和独立工具 `sgate-vpn`。内置 VPN 已包含在客户端和服务端中。竞态测试需要 C 编译器。可用 `sudo make install` 安装已构建程序。

- [部署与参数参考](docs/reference.md) · [配置示例](samples/README.md) · [软件架构](docs/architecture.md)
- [UDP/DTLS VPN](docs/vpn-udp.md) · [QUIC 监控与性能](docs/quic-performance.md)
- [Unix 打包脚本](package/package-release.sh) · [Windows 安装包构建](package/build-windows-installer.bat) · [许可证](LICENSE)

## 参与开发

欢迎提交 [Pull Request](https://github.com/fly-speed/sgate/pulls)。请在 [Issues](https://github.com/fly-speed/sgate/issues) 中附上系统、版本、复现步骤和脱敏日志。请勿公开共享密钥、私钥、账号文件或客户端配置包。
