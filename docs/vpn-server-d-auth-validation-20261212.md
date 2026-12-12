# server-d 接入 server-c 认证排查（2026-12-12）

## 根因

D 的证书 CN 和 DNS SAN 均为 `server-d`，使用现有三节点相同的组网 CA。C 实际收到的 UDP 连接来源为 `60.205.166.201`，与 C 给 `server-d` 配置的来源 IP 一致。

D 的 `server-c` 成员条目误用了 C 给 `server-b` 签发的 KEY，而非 C 给 `server-d` 签发的独立 KEY。通过规范化 KEY 后比较 SHA-256 确认，不在报告、日志或终端输出原始 KEY。C 的运行错误为 `mesh access KEY authentication failed`。

## 已执行修正

通过已授权的 root SSH，原子替换 D 当前成员文件，只修改 `server-c` 条目的 KEY。使用 C 已有 `server-d` 授权中的 KEY，不修改 C 授权，也不更换证书、节点 ID、VPN IP、网段或其它成员字段。写入前校验原文件摘要，保留所有权和权限。

四节点原配置备份位于各自 `/opt/soft/sgate-backups/server-d-auth-20261212/before.json`，目录仅 root 可访问，备份文件权限为 0600。文件包含凭据，不应公开。

## 运行修复（已执行）

用户确认 D 的管理凭据后，通过管理 API 保存已修正的 D 成员文件，并仅应用 D 的 VPN。D→C 身份认证恢复，首次测试 `10.77.4.1 → 10.77.3.1` 为 4/4，无丢包，连接使用 TCP。未重启整个 sgate 服务。

现有 C 未开启中继；现有实现只支持直接链路或经过一个中继，因此单独 D→C 不能让 D 到达 A。为满足四节点互通，保留 D→C 成员配置，并增加 D→B 主动连接及 `relay=true`，使用现有 B 作为中继。在 B 新增 `server-d / 60.205.166.201` 的独立接入授权，通过在线保存即时加载；其它授权逐项校验保持不变，B 的 VPN generation 未变化。随后仅再次应用 D 的 VPN。

原拓扑 A→B、C→B 保留；D 新增到 B 的 QUIC 链路，到 A 可经 B 转发。未修改 A/B/C 的成员文件、CA、节点证书、主配置或 VPN IP，未启用 C 中继。D 的主配置、CA、节点证书及地址也保持不变。

## 四节点验证

验证脚本位于 `artifacts/server-d-auth-20261212/verify-four.py`，各节点报告为 `*-four-node-verified.json`。报告只含拓扑和连通性，不含 KEY。四节点共十二个方向全部通过，每个方向 5/5，无丢包，总计 60/60。D↔C 运行链路为 TCP，D↔B 为 QUIC，D↔A 经 B 中继。A/B/C 的原连接会话代次及 VPN generation 均未变化，配置无待应用状态。

检查项目：

- A/B/C/D 地址依次为 `10.77.1.1`、`10.77.2.1`、`10.77.3.1`、`10.77.4.1`。
- 每台节点分别对其它三台发送 5 个 ICMP 请求，覆盖十二个方向。
- A/B/C 运行 VPN generation 与操作前一致；A↔B、C↔B 原直接连接的 traffic generation 不变，确认未重建原连接。
- A/B/C/D 原主配置、CA、节点证书及接口地址保持不变；仅允许 B 授权文件新增 D、D 成员文件修正 C 的 KEY 并增加 B。
- 配置无待应用状态。测试结束后注销本次管理会话并清理本次会话缓存，保留 root 私有备份以便回退。
