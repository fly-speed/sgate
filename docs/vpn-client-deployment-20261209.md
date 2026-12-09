# 客户端跨节点、P2P 与自动回退实测（2026-12-09）

Ubuntu 和 Windows 均已部署最新版，并分别连接不同服务节点。跨节点互通、稳定 P2P 直连、直连失败后自动中转、解除故障后的直连恢复均已实际通过。测试后两客户端及两服务节点保持运行。

## 部署结果

| 项目 | Ubuntu | Windows |
| --- | --- | --- |
| 物理地址 | 192.168.1.5 | 192.168.1.136 |
| 服务节点 | A：39.97.46.27 | B：180.76.140.113 |
| VPN 端点 | quic://webcool.cn:28445/vpn | quic://180.76.140.113:28445/vpn |
| 分配的 VPN IP | 10.77.0.2 | 10.77.0.130 |
| 实际虚拟网卡 | sgate1 | sgateVPN |
| 构建时间（UTC） | 2026-12-09T04:05:56Z | 2026-12-09T04:05:56Z |
| 客户端程序 | /opt/soft/sgate/sbin/sgate-client | C:\Program Files\sgate\bin\sgate-client.exe |
| 原安装备份 | /opt/soft/sgate-backups/20261209-clients/install-before.tgz | C:\sgate-backups\20261209-clients |

已更新两端程序和前端；Windows 同时更新了控制器。两端安装文件哈希均匹配各自最新构建：

```text
Ubuntu: 623d0cc9a8bc19408c416fe3ebb51ee52fcadf3bd1358859764b83b592ab5980
Windows: cd3d8bd0f5e145c2be6f67c1afbd61569010b7e34a1c7319e4ff18207601e22a
```

Windows 使用官方 Wintun 0.14.1，下载包 SHA-256 已按项目固定值核验。TLS 校验保持开启；Windows 信任本次服务节点部署生成的 CA，服务端证书包含 B 公网 IP SAN。测试凭据均为新生成，代理密钥没有改动。

客户端使用 `vpn-mode=only`、`vpn-peer-mode=auto`、`vpn-ice-policy=all`、MTU 1280，仅将 `10.77.0.0/24` 路由到 VPN，不修改原默认出网路由或 DNS。原管理员文件保留，测试配置使用独立管理员文件；测试管理员为 `client-test-admin`，密码及 VPN 凭据只保存在本机受限记录中。

## 服务节点设置

服务节点间的身份、来源 IP + KEY 授权及网段通告保持原配置。两台节点的 VPN QUIC 监听为 UDP 28445，P2P 发现监听为 UDP 28444；两端均开启客户端互访。

A 保留原账号并新增 `crossmesh-ubuntu-20261209`；B 使用独立账号文件 `conf/mesh-live/vpn-crossnode-client-accounts.json`，允许 `crossmesh-windows-20261209`。两节点分别使用新生成的 VPN 专用共享密钥，代理共享密钥没有改变。服务端配置变更前均已备份至各自 `/opt/soft/sgate-backups/20261209-clients/`。

最终服务端快照确认：A 的客户端为 `10.77.0.2`，B 的客户端为 `10.77.0.130`；A、B 组网链路在线。

## 互通与数据完整性

- Ubuntu→Windows 初始 ping 为 12/12；Windows→Ubuntu 为 5/5。
- Ubuntu 客户端经 A→B 访问 B 节点 VPN IP、双向 TCP 应用数据校验均通过。
- 两客户端在稳定直连、故障中转、直连恢复三个阶段，均完成双向 TCP 传输。每阶段、每方向为 **1,114,112 字节**，接收长度和 SHA-256 一致。

首轮业务可能在 ICE 协商期间走主中转，因此额外在双方明确为 `direct` 后重新采样和传输，以下稳定直连结果不包含该初始协商阶段。

## 稳定 P2P 的证据

两端均报告 `state=direct`、`tcp_state=direct`、ICE 候选 `host → host`、`data_transport=tls-tcp`，并协商了四条 TLS 数据通道。UDP/ACK 使用独立加密数据通道。

| 客户端 | 直连发送增长 | 直连接收增长 | 主 VPN 发送/接收增长 |
| --- | ---: | ---: | ---: |
| Ubuntu | 1,168,200 B | 1,217,756 B | 0 / 0 B |
| Windows | 1,219,420 B | 1,167,792 B | 0 / 0 B |

结合双方应用校验，证明业务数据实际通过客户端 P2P 传输，而非只展示直连状态。

## 直连故障、自动中转与恢复

在 Ubuntu 创建仅用于本次测试的 IPv4/IPv6 `SGATEP2PTEST1209` 规则链，临时阻断 Windows 物理 IPv4、物理 IPv6 及对应 NAT 地址之间的 TCP/UDP，保留服务节点地址和管理连接。预设 180 秒自动清理；正常测试结束时提前主动删除规则。没有改动其它规则或关闭防火墙，也没有修改 peer-mode 来强制中转。

1. 注入前双方为直连；注入后首次采样（约 4.3 秒）观察到双方自动转为 `relay`。该时间包含采样开销，不是严格切换时延指标。
2. 故障期间主 VPN 仍为 `connected`，两端 VPN 会话 generation 未改变，未通过重启客户端或重建 VPN 实现恢复。
3. 故障期间双向 TCP 长度和 SHA-256 均正确。路径为 Ubuntu→A→B→Windows，反向相反；这是现有 VPN/mesh 主中转，不是 TURN。
4. 删除故障规则后双方自动恢复 `direct`，再次完成双向完整数据校验。

故障中转阶段计数：

| 客户端 | 主 VPN 发送增长 | 主 VPN 接收增长 | 直连发送/接收增长 |
| --- | ---: | ---: | ---: |
| Ubuntu | 1,359,292 B | 1,206,472 B | 0 / 0 B |
| Windows | 1,230,632 B | 1,196,124 B | 0 / 0 B |

同期 A 的组网发送/接收增长为 1,359,712 / 1,207,052 B，B 为 1,206,968 / 1,196,628 B，证明服务节点组网承载了中转业务。

恢复后的完整数据阶段，两端主 VPN 发送/接收增长再次均为 0；Ubuntu 直连发送/接收增长 1,167,668 / 1,175,456 B，Windows 为 1,176,764 / 1,167,416 B。阶段间计数包含协议相关 IP 流量，不作为应用吞吐或无丢包保证。

## 测试接收器与清理

Windows 存在既有的 `powershell.exe` 入站阻断规则，导致 PowerShell 测试接收器虽监听仍无法连接。保留该规则，改用自行构建、核验哈希的一次性 Go 接收器；它只绑定 VPN IP 的 TCP 29346、只接受一次连接，并设置超时。该调整没有改动 VPN 产品数据通道。

结束时确认：

- Ubuntu 的 IPv4、IPv6 故障链均已删除。
- Windows 临时 TCP 29346 测试防火墙规则已删除，数据接收任务已结束。
- Windows 临时验证循环及本机部署传输 HTTP 服务已结束。
- 两客户端默认出网路由均与部署前相同。
- 保留用于正常 P2P 的限定程序/网段规则、运行中的客户端及正确配置；未执行回滚。

原始计数、阶段数据校验、转换轨迹和最终核验位于本机被 Git 忽略、权限受限的 `artifacts/client-deployment-20261209/`；测试凭据在其中 `private-test-credentials.json`，不应发布或提交仓库。

本次两客户端位于同一物理局域网，验证了跨服务节点组网、局域网 P2P 以及实际链路受阻后的自动主中转；未覆盖不同运营商/NAT 环境，也未重新进行吞吐基准测试。
