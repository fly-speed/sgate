# sgate

**加密 TCP 端口代理 · 独立 IPv4 VPN**

当前版本 `2.0.1` · [English documentation](README.en.md)

sgate 用两个进程连接本地与远端网络。只需访问 SSH、数据库或内网 Web 服务时，映射所需 TCP 端口即可。希望应用按系统路由访问远端网络时，可以启用独立 VPN。两种模式可同时运行，并可通过 Web 管理界面配置和观察。

![sgate 的 TCP 端口代理和 IPv4 VPN 数据路径](docs/images/sgate-paths.svg)

## 先选使用场景

| 你想做什么 | 选择 | 应用如何接入 |
| --- | --- | --- |
| 从本机访问远端 SSH、数据库或内网 Web | **TCP 端口代理** | 连接本机映射端口。客户端可配置多条映射 |
| 让服务端一侧访问客户端内网的 TCP 服务 | **反向 TCP 代理** | 服务端监听反向端口，由已授权客户端连接内网目标 |
| 让浏览器等应用按系统路由走 VPN | **独立 IPv4 VPN** | 应用照常运行，系统把匹配路由的 IP 包交给虚拟网卡 |

客户端支持 **macOS、Linux、Windows**。服务端支持 **macOS、Linux**。Windows 包另附独立控制 APP，可启动和停止客户端进程，并打开 Web 管理界面。开启 VPN 需要虚拟网卡和网络管理权限。 [Windows 客户端指南](docs/vpn.md#windows-客户端)

## 快速安装

**macOS / Ubuntu** 选择对应架构的 `sgate-2.0.1-<系统>-<架构>.tar.gz`。Apple Silicon 和 ARM64 Ubuntu 用 `arm64`，Intel Mac 和常见 x86_64 Ubuntu 用 `amd64`。解压后运行包内的安装脚本。以下用 Apple Silicon 和用户目录举例。

```sh
shasum -a 256 -c sgate-2.0.1-macos-arm64.tar.gz.sha256  # Ubuntu 可用 sha256sum -c
tar -xzf sgate-2.0.1-macos-arm64.tar.gz
cd sgate-2.0.1-macos-arm64
PREFIX="$HOME/.local/sgate" ./install.sh
```

系统级安装可运行 `sudo ./install.sh`，默认目录为 `/opt/soft/sgate`。安装包包含两端程序、配置模板和 Web 文件。安装会保留已有配置和密钥，且不启动服务。

**Windows** 双击安装包，安装完成后从开始菜单打开 **sgate Client**。也可解压便携包，运行 `bin/sgate-control.exe`。首次连接服务器前需配置服务器地址和共享密钥。使用 VPN 时，以管理员权限运行客户端，并将与客户端架构匹配的 `wintun.dll` 放在 `sgate-client.exe` 同目录。 [Windows 构建和部署](docs/vpn.md#windows-客户端)

**从源码构建** 需要 Go 1.24 或更新版本。在仓库根目录运行 `make build`，将客户端、服务端和独立 `sgate-vpn` 编译到 `bin/`，再用 `sudo make install` 安装；跨平台打包可运行 `./package/package-release.sh ubuntu amd64` 或 `./package/package-release.sh macos arm64`。Windows 安装包构建入口是 `package\build-windows-installer.bat`。运行 `sgate-client -version` 查看版本，或用 `sgate-server -verbose` 同时查看构建时间。

打包无需 sudo：在 `package/` 目录运行 `./package-release.sh ubuntu amd64`，归档和 SHA-256 校验文件默认输出到仓库的 `dist/`。第三个参数可指定其他有写权限的输出目录。可用 `GO=/绝对路径/go` 指定编译器。解压后运行 `./install.sh --help` 查看安装参数，运行 `sudo ./install.sh` 安装到 `/opt/soft/sgate`。

## 第一次跑通代理

以下用同一台 macOS 或 Ubuntu 机器验证。默认模板让客户端的 `127.0.0.1:9000` 经服务端的 `127.0.0.1:8081` 访问后端 `127.0.0.1:8080`。若示例端口已被占用，请选用空闲端口，并同步修改两端的 `.cf`、客户端的 `conf/sgate-proxies.json` 和下方命令。

服务端两种启动方式统一使用 `master_service = 127.0.0.1|8081`：独立模式由程序监听，托管模式由 acl_master 监听并传入句柄。无需再配置单独的 `listen`；设置 `tls-cert`、`tls-key` 后使用 HTTPS/WSS。

客户端只通过端口映射建立代理连接，独立 `server` 配置项不再生效，`-server` 参数已移除。首次安装的 `conf/sgate-proxies.json` 初始化为 `[]`，客户端保持空闲；在前端添加映射后，使用各条映射的 `listen`、`server` 和可选 `addr`，并自动同步框架 `master_service`。客户端配置文件中的未知项（包括旧 `listen`、`server`）会记录警告后忽略，不会阻止启动；日志给出文件、行号及项名，不记录取值。已有独立 `server` 配置应改为端口映射，忽略旧项不会恢复旧代理连接。

1. 在安装目录的 `conf/sgate-client.cf` 和 `conf/sgate-server.cf` 中，把示例 `password` 改成相同的自选密码。同一安装目录下的两端共用 `conf/sgate.key`。
2. 分别打开三个终端，运行下面的三个程序（HTTP 后端需要 Python 3）。若用的是系统级安装，将 `$HOME/.local/sgate` 换成实际安装目录，并以有权读取配置的用户运行。

```sh
# 终端 1：启动仅供测试的 HTTP 后端
demo=$(mktemp -d)
printf 'sgate OK\n' > "$demo/index.html"
python3 -m http.server 8080 --bind 127.0.0.1 --directory "$demo"

# 终端 2：启动 sgate 服务端
"$HOME/.local/sgate/sbin/sgate-server" -alone -f "$HOME/.local/sgate/conf/sgate-server.cf"

# 终端 3：启动 sgate 客户端
"$HOME/.local/sgate/sbin/sgate-client" -alone -f "$HOME/.local/sgate/conf/sgate-client.cf"

# 另开终端验证，应看到 sgate OK
curl --noproxy '*' http://127.0.0.1:9000/
```

3. 打开客户端管理页 `http://127.0.0.1:9081/` 和服务端管理页 `http://127.0.0.1:8081/admin/`。首次登录按启动日志提示读取初始化令牌文件（由各自的 `admin_setup_token_file` 指定），并创建独立的 Web 管理员账号。

通过 Nginx 提供 HTTPS 管理入口时，后端若为本机 HTTP 8081，应使用 `proxy_pass http://127.0.0.1:8081;` 并保留 `/admin/` 路径。外部 HTTPS 不代表后端也是 HTTPS；协议写错会导致 TLS 握手失败和 502。完整示例、转发头、验证命令及本次故障排查见 [Nginx Web 管理反向代理指南](docs/web-admin-nginx.md)。

忘记服务端管理员密码时，停止服务端、删除 `conf/admin-server-users.json`，再运行 `bin/sgate-server-reset-admin.sh` 生成新初始化令牌，启动服务后重新创建管理员。Windows 客户端可在控制窗口点击「重置管理员密码」，按提示备份账号并重新建号，详见 [Windows 恢复步骤](docs/vpn.md#恢复网页管理员密码)。macOS 和 Linux 客户端对应删除 `conf/admin-client-users.json` 并运行 `bin/sgate-client-reset-admin.sh`。自定义存储路径和完整操作见 [管理密码恢复说明](docs/reference.md)。

只测试命令行代理时，保持上述 HTTP 后端运行，在源码目录执行 `make build` 后，分别在两个终端运行 `./server-alone.sh` 和 `./client-alone.sh`。安装后对应脚本位于安装目录的 `bin/`。它们以前台 alone 模式运行，按 Ctrl+C 退出；默认使用同一份 `sgate.key` 和测试密码 `sgate-test-password`，将 `127.0.0.1:9000` 转发到 `127.0.0.1:8080`。脚本直接传入命令行参数，不加载 `.cf`，也不启用管理页。

可以追加参数覆盖默认值，例如 `./client-alone.sh -master_service 127.0.0.1:9001`。两端均支持通过 `SGATE_PASSWORD`、`SGATE_KEY_FILE` 环境变量或追加的 `-password`、`-key-file` 指定相同的密码和共享密钥。

部署到两台机器时，客户端在「代理配置 → 代理映射」填写服务端地址，服务端填写后端目标，并只开放所需的监听。两端使用相同的共享密钥及匹配的代理凭据。若映射单独指定后端，将它加入服务端 `allowed-targets`。跨公网使用 WSS 或 QUIC 时，配置证书并校验服务端名称。 [部署参考与反向代理](docs/reference.md) · [配置示例](samples/README.md)

客户端可在「代理配置 → 代理连接」的 `key-file` 项下修改共享密钥文件内容。保存新密钥后，使用「保存并应用」让运行中的配置读取它。

## 用 sgate 组建 VPN 内网

多台服务端还可组成保留公网出口的虚拟内网，客户端可跨服务端互访，并按需尝试加密 P2P 直连。参见 [组网与直连配置](docs/vpn-mesh.md)。接收方在「允许对端接入」登记来源 IP 和身份、签发 KEY，发起方在「主动连接」填写目标端点和 KEY。双方校验证书，一条连接即可双向传输。支持 D→C→B→A 多级中继及直连恢复回切。升级前请[迁移旧配置](docs/vpn-mesh.md#从旧组网配置迁移)。各端只需配置可信中继，即可学习其邻居的签名地址，无需维护相同的全员名单；[真实环境验证](docs/vpn-transit-stream-validation-20261201.json)保留了本轮中位数达标与稳定性仍未通过的完整结果。

组织内部部署可通过 `SGATE_MESH_CA_DIR` 显式生成含 CA 签名私钥的专用安装包（文件名带 `-private-mesh-ca`），详见[统一 CA 与私密打包](docs/vpn-mesh.md#使用统一-ca-签发和制作专用安装包)。包内签名私钥可签发受信任节点证书，应保密保存。

服务端通过管理页保存正在使用的接入授权文件后，新增授权立即在线生效，无需重启；修改或删除授权只关闭使用旧授权的会话，详见[接入授权在线更新](docs/vpn-mesh.md#接入授权在线更新)。

服务端「VPN 配置 → 证书管理」支持创建 CA、按节点 ID 签发独立证书，并下载 ZIP 证书包供其它节点直接导入；详情见[证书管理流程](docs/vpn-mesh.md#vpn-证书管理页)。签发和导入不自动修改运行配置。

首次安装时，可在服务端 VPN 向导或参数页的组网节点证书旁点击「本机生成证书 / CSR」，选择使用统一 CA 签发节点证书、新建 CA 和节点证书，或生成私钥及 CSR 交给现有 CA 签发。私钥保存在服务器，生成只填入草稿。新 CA 必须加入其它节点的信任配置，详见[本机生成组网证书](docs/vpn-mesh.md#本机生成组网证书)。

让位于不同网络的设备连接同一台 sgate 服务端，即可加入同一个虚拟 IPv4 子网。服务端在客户端认证后为它分配 VPN 地址。开启客户端互访后，发往其他在线设备 VPN 地址的报文由服务端转发。例如，居家笔记本可以用办公室工作站的 VPN 地址访问其 SSH 服务。

![sgate VPN 内网架构。居家笔记本、办公室工作站和云主机通过加密隧道连接同一服务端](docs/images/sgate-vpn-network.svg)

- 两端配置相同的 `vpn-network`，例如图中的 `10.77.0.0/24`。该网段应避开各设备已有的网络。
- 在服务端设为 `vpn-mode = both` 或 `only`，并设置 `vpn-allow-client-to-client = true`。客户端互访默认关闭，由该选项单独控制。
- 各客户端应有到 VPN 子网的路由。如果只想让 VPN 内网流量走隧道，可设置 `vpn-routes = 10.77.0.0/24`。启动后在「实时概览」查看实际分配的 VPN 地址，并确保目标服务和主机防火墙允许来自该 VPN 子网的连接。
- 多服务节点可使用[简易地址分配](docs/vpn-mesh.md#简易地址分配)：在已规划的 `/16` 整体网段内，按节点编号生成 `/24` 节点子网及 `.1` 服务节点地址，支持推荐可用编号和已知地址冲突检查。只有明确填入并保存才修改地址，现有配置继续保留高级手动模式。

## 启用独立 VPN

可以使用下方的 [Web 配置向导](#web-配置向导)，也可以在「VPN 参数」页手动配置。「VPN 参数」页按基础连接、身份认证、证书、路由与 DNS、P2P、组网、TURN、性能等子类展示，每个最内层分类最多 5 个现有参数；基础类默认展开，其余可独立折叠，并按客户端/服务端分别保留展开状态。校验失败会自动展开错误参数所在分类。VPN 参数支持独立保存为待应用配置：只检查本项的格式和范围，不要求其它账号、证书或文件已配齐；支持在线更新的项会尝试即时生效，暂不可用时仍保存并提示待应用。开启组网时专门检查组网依赖，失败会展开并定位错误参数，保留未保存草稿；其它关联完整性在应用或重启 VPN 时检查。

服务端在这些小分类之上，再按「基础与运行」「客户端接入与访问」「服务节点组网」「TURN 中继服务」四个用途大类组织。大类显示参数总数和用途说明，默认只展开基础类，独立保留折叠状态；错误定位会自动展开对应的全部层级。

服务端「服务节点组网」新增 `vpn-mesh-enabled` 开关，关闭后保留节点配置；监听和证书项分别位于「组网监听」「组网证书」，各项显示默认值及适用的示例。省略开关时组网关闭，详见 [组网配置及默认值](docs/vpn-mesh.md#服务端配置)。

1. **服务端** 在「VPN 配置 → VPN 参数」把 `vpn-mode` 设为 `both`（代理与 VPN 共存）或 `only`（仅 VPN），选择监听地址并应用。TCP 和 WSS 共用 `vpn-tcp-listen`，QUIC 使用 `vpn-quic-listen`，纯 UDP 使用 `vpn-udp-listen`。
2. **客户端** 选择对应模式，填写 `vpn-server`，例如 `quic://vpn.example.com:8444/vpn`。两端的 VPN 子网、MTU 和共享密钥须匹配。使用私有 CA 时，在客户端设置 `vpn-tls-ca` 或复用 `tls-ca`。服务端在认证后自动分配虚拟 IPv4 地址。
3. 修改 URL 后，可以直接点保存图标右侧的「测试 VPN 连接」。测试使用当前表单，检查连接、认证和回显，无需保存，也不会接管系统路由。
4. 保存并应用后，在客户端「实时概览」手动启动 VPN。进程启动或重启后仍需手动启动。停用时点击「停止 VPN」恢复网络设置。发现上次留下的恢复记录时，页面会提示先确认清理。

启动前请检查 `vpn-routes` 和 DNS 设置。示例中的两条 IPv4 `/1` 路由覆盖全部 IPv4 地址。需要按用户授权时，在服务端「VPN 账号」创建账号，在客户端「VPN 服务器」为对应服务器填写凭据或导入配置包。服务端可新增、修改、禁用和删除账号。代理账号、VPN 账号与 Web 管理员账号分别管理。 [VPN 完整部署、权限与路由说明](docs/vpn.md)

![客户端 VPN 参数页。VPN 地址右侧是保存和连接测试图标](docs/images/vpn-settings.png)

组网成员表和 TURN 账号文件支持上传及在线创建、添加和删除条目；组网 CA、节点证书及私钥支持上传替换。Unix 安装包提供 `conf/mesh-default` 测试证书套件（server-a、server-b、server-c，不含 CA 私钥），已有目录升级时保留。测试私钥是公开的，正式部署须替换。TURN 参数显示真实默认值及建议示例，公网 IP 需填写实际地址。操作及文件格式见 [组网文件管理和 TURN 默认值](docs/vpn-mesh.md#文件上传与在线管理)。

## ICE、STUN 与 TURN

在「VPN 参数 → P2P 与 ICE」或 TURN 分类中点击「了解 ICE / STUN / TURN」，可在当前页面打开说明；客户端 VPN 配置向导的 ICE 策略旁也有入口。说明可离线阅读，支持中英文，关闭后继续编辑原表单。

- **ICE**（交互式连接建立）：收集、交换候选地址，执行双向连通性检查并选定可用路径。标准 ICE 遵循 [RFC 8445](https://www.rfc-editor.org/rfc/rfc8445)，不保证一定能够直连，也不表示已经完成带宽测速。
- **STUN**：帮助发现 NAT 映射后的公网 IP/端口，并用于连通性探测。直连建立后，业务数据无需经过 STUN 服务器。
- **TURN**：提供中继地址并转发业务数据，需要配置可用服务和认证信息；TURN 中继与原 VPN 服务端中转是不同路径。

`vpn-peer-mode = auto` 才会尝试客户端 P2P；`vpn-peer-mode = relay` 保持 VPN 服务端中转。`vpn-ice-policy` 的选项如下：

| ICE 策略 | 含义 |
|---|---|
| `all` | 标准 ICE，允许本机地址、公网映射和已配置的 TURN 中继候选 |
| `relay` | 仅使用 TURN 中继候选，不尝试客户端直连 |
| `legacy` | 旧版打洞机制，用于兼容旧版部署 |

`all` 不会自动提供 TURN 服务，应通过 `vpn-ice-servers-file` 配置所需的 STUN/TURN 地址及 TURN 凭据。P2P 路径建立失败或失效时，sgate 自动回退到原 VPN 服务端中转，前提是原 VPN 会话及转发路径仍可用。客户端互访还须在服务端启用 `vpn-allow-client-to-client`；它与服务节点之间的 `vpn-mesh-*` 组网属于不同配置。详见 [ICE 路径、候选地址与配置说明](docs/vpn-mesh.md#ice-stun-turn)。

## Web 配置向导

先配置服务端，再配置客户端。登录各自的 Web 管理页后，在侧栏选择「VPN 配置向导」。以下以 QUIC 为例。

### 服务端

1. **监听参数**。选择「代理与 VPN 共存」或「仅 VPN」，填写至少一个监听地址。QUIC 示例使用 `0.0.0.0:8444`。为 QUIC、TCP 或 WSS 配置匹配的 TLS 证书和私钥，或复用已有的 TLS 文件。确认共享密钥、VPN 子网和 MTU，并按部署环境设置转发和 NAT。
2. **VPN 账号**。需要按用户认证时，填写用户名和密码，点击「新增 VPN 账号」。账号立即保存。仅使用共享密钥时可直接进入下一步。
3. **服务节点内网组网（可选）**。配置节点身份、本节点地址段（`vpn-mesh-network`）、VPN IP（`vpn-mesh-ip`）、成员表、监听与双向认证证书；地址段自动通告，无需在成员表录入远端地址池，服务节点可通过内网 IP 互通；服务器自身默认出网路由保持不变。可上传或在线编辑成员表，并配置本节点接入授权（实际外网来源 IP + 独立 KEY）。
4. **P2P NAT 穿透（可选）**。允许客户端互访、配置 P2P 地址发现监听；按需开启内置 TURN，UDP、TCP 建议使用 8449，TLS 建议使用 8450。在空监听框按 Tab 可填入示例。配置公网 IP 并放行监听和中继端口。留空 TURN 账号文件时，允许中转且未配置 ICE 服务的新版客户端可通过 `vpn-peer-mode = auto` 获取会话临时凭据。直连失败自动回退原 VPN 服务端中转。
5. **保存与应用**。点击「保存并应用 VPN 配置」。服务端会自动尝试启动监听，在「实时概览」确认监听状态。

两个可选步骤均可跳过；跳过保留已有配置，最后应用时统一校验并定位错误。详细操作见 [VPN 向导说明](docs/vpn.md#在原客户端服务端及网页中使用推荐)。以下截图展示基础配置界面，可选步骤以当前页面为准。

![服务端向导第 1 步，选择运行模式和监听地址](docs/images/vpn-wizard-server-1.png)

<details>
<summary>查看账号与应用界面（旧版步骤编号）</summary>

![服务端向导第 2 步，VPN 账号](docs/images/vpn-wizard-server-2.png)

![服务端向导第 3 步，保存与应用](docs/images/vpn-wizard-server-3.png)

</details>

### 客户端

1. **连接参数**。选择运行模式，设置 MTU、DNS 等通用参数。MTU 须与服务端一致。
2. **VPN 服务器与账号**。在此设置服务端证书校验。系统已信任时无需上传 CA，私有证书可导入 PEM。从「VPN 服务器」列表选择已有服务器，向导会带出地址和 VPN 子网，并复用该服务器的共享密钥和账号，无需重新输入。也可以点击「添加 VPN 服务器」，测试后添加。新记录立即同步到列表并在向导中选中，取消向导仍会保留记录。完成向导并应用前不会切换服务器。手动配置时，填写服务端地址（例如 `quic://vpn.example.com:8444/vpn`）和 VPN 子网，导入与服务端一致的共享密钥。服务端要求账号时，输入用户名和密码，点击「保存 VPN 凭据」。仅使用共享密钥时无需填写账号。点击地址旁的「测试」可检查连接。
3. **P2P NAT 穿透（可选）**。默认由服务端中转。点击「跳过此步骤」会在最终保存并应用后关闭 P2P，即使此前已启用。选择启用时可设置网卡和 ICE。默认校验服务端证书，UDP 单独校验控制连接。仅在隔离测试环境中可勾选「跳过服务端证书校验（仅限测试）」。该选项按服务器保存，仅在 P2P 启用时生效，主连接和 P2P 控制连接都将无法验证服务端身份。系统已信任证书时无需上传 CA。
4. **测试与应用**。点击「测试 VPN 连接」，用当前参数和已保存的凭据检查连通性、认证和回显。确认后可选择「保存并应用 VPN 配置」，再到「实时概览」手动启动，也可选择「保存、应用并启动 VPN」并在向导中查看连接状态。

需要轮换服务器时，打开客户端「VPN 配置 → VPN 服务器」。为每台服务器填写名称、地址、VPN 子网（`vpn-network`）、共享密钥和可选账号。可先点击「测试连接」，确认后点击「添加服务器」，再选择「切换」。运行中的 VPN 会重连，已停止的 VPN 保持停止。每台服务器独立保存证书校验开关和 CA 路径，共用路由和 P2P 设置。新添加的服务器默认校验证书，旧记录沿用原设置。QUIC、TCP、WSS 也可点击「获取并核对证书指纹」，通过可信渠道向管理员核对 SHA-256 后再确认。固定证书仍需匹配域名或 IP，换证后需重新确认。可在列表中测试已保存的服务器，或点击「编辑」修改并测试草稿。密钥和密码留空时保留原值。保存当前服务器会让运行中的 VPN 重新连接。

![旧版客户端向导第 1 步，地址与密钥现已移至第 2 步](docs/images/vpn-wizard-client-1.png)

<details>
<summary>查看旧版客户端向导的账号与应用界面</summary>

![客户端向导第 2 步，VPN 账号](docs/images/vpn-wizard-client-2.png)

![客户端向导，测试与应用（旧版）](docs/images/vpn-wizard-client-3.png)

</details>

客户端导入文件时立即写入配置目录，应用后才会使用新路径。服务端的「上传覆盖」会立即替换现有文件，包括代理共用的文件。两端应用时也会一并应用磁盘上待生效的配置，可能中断现有连接。

## 为什么这样设计

**代理按连接转发，VPN 按 IP 包转发。** 端口代理只转发选定的 TCP 服务，无需改变系统路由。VPN 通过虚拟网卡接管配置的 IPv4 路由，适合多个应用共用一条隧道。两者使用不同入口，代理 URL 通常是 `/tunnel`，VPN URL 使用 `/vpn`。

**代理断线恢复有明确边界。** WS/WSS 用一条连接复用多路 TCP。原生 QUIC 则为每个业务连接分配独立流，并分别维护确认、队列和重放状态，减少慢连接拖住其他连接的机会。短时断线可在保留窗口内恢复，缓存和流数上限用于控制资源占用。 [代理架构和协议](docs/architecture.md) · [QUIC 性能基线](docs/quic-performance.md)

**VPN 允许按链路选择外层传输。** 四种方式都加密并支持 VPN 专用账号。实际选择应看目标网络的连通性、负载下延迟和吞吐。

| VPN 方式 | 数据怎样传 | 何时考虑 |
| --- | --- | --- |
| `quic://` | QUIC DATAGRAM 承载 IP 包，使用 QUIC 拥塞控制，IP 数据报不重传 | UDP 路径稳定，希望使用 QUIC 拥塞控制 |
| `udp://` | DTLS 加密。握手及部分控制包可重试，业务包不由隧道重传 | 希望减少外层重传，由内层协议自行处理丢包 |
| `tcp://` | TLS/TCP 可靠传输 | UDP 受限，需要直接走 TCP |
| `wss://` | TLS 上的 WebSocket 可靠传输 | 部署入口需要标准 WebSocket |

同一个连接的 TCP/WSS 可靠传输会按序交付，弱网时丢包可能拖延后续数据。QUIC DATAGRAM 和纯 UDP 允许业务数据丢失，应用表现取决于内层协议和链路。纯 UDP 仅用于独立 VPN，TCP 端口映射的应用入口仍然是 TCP。 [纯 UDP 协议与测试](docs/vpn-udp.md)

## 继续阅读

- [部署与测试参考](docs/reference.md) · 参数详解、TLS、acl_master、反向代理、白噪音和历史回归记录
- [实时监控与性能](docs/quic-performance.md) · QUIC 指标、测试口径与弱网基线
- [配置示例](samples/README.md) · SSH、Web、账号、多端口映射与测试证书

许可证见 [LICENSE](LICENSE)。

服务节点组网接入需同时通过双向证书及实际来源 IP + 独立 KEY 认证，配置与双向授权示例见 [组网接入认证](docs/vpn-mesh.md#服务节点接入认证来源-ip-与独立-key)。
