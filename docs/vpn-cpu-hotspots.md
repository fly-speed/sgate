# VPN 四种通信模式 CPU 耗时热点

本记录保存独立 VPN 的 TCP/TLS、UDP/DTLS、QUIC 和 WSS 四种模式在大文件下载时的服务端 CPU 热点，用于后续优化时选择方向和对照复测。热点主要分布在内存复制、内核同步、系统调用、任务切换及加密等操作；单个叶子函数的占比不足以代表完整收发路径的成本。

## 采样基线

| 项目 | 内容 |
| --- | --- |
| 采样日期 | 2026-11-28 |
| 分析对象 | `sgate-server`，客户端发送文件、服务端 wget 接收 |
| 通信模式 | TCP 模式使用 TLS；UDP 模式使用 DTLS；另包括 QUIC 和 WSS |
| 服务端二进制 SHA256 | `c403b1818372ab8fe29751573d92f0a92782e8d8de6657dff77e65f37148f81e` |
| 测试文件 | `messenger365-2.3.0-update-all-ubuntu24-amd64.tar.gz`，216219257 字节 |
| 测试文件 SHA256 | `4656ae8966b9863354b0b418154a060d32cd6866df89109e4890d1d0e5c12c46` |
| 采样事件 | `task-clock`，`perf record -F 997 -g` |
| 排名口径 | `perf report --no-children`，函数自身 CPU 时间占比 Self |

UDP、QUIC、WSS 复用第三轮优化时的采样，TCP 随后补采；四种模式使用同一服务端二进制和同一文件，并非同一时刻采样。采样同时启用了系统调用 tracepoint 计数，存在额外开销；这些记录用于定位热点，不代替无采样干扰的吞吐和 CPU 验收结果。

## 占比含义

- **Self** 仅统计函数自身代码中的 CPU 样本，不包含子调用。下表按此值排序，保留前 10 项。
- 百分比的分母是该模式采样中的进程 CPU 时间，不是墙钟时间、单次调用延迟，也不是整机 CPU 使用率。各模式分母不同，不能只比较百分比来判断绝对 CPU 成本。
- **累计耗时 Children** 包含子调用；父子路径之间存在包含关系，不能相加。系统调用封装函数的 Self 也不等于完整系统调用成本。
- `_raw_spin_unlock_irqrestore` 的高占比表示样本落在锁释放和中断恢复路径，不能仅据此认定存在锁竞争。
- 函数占比较分散，前 10 项之和小于 100%；编译器生成的 `.isra.0` 和 `.abi0` 后缀属于本次符号身份。

## TCP 模式前十热点

| 排名 | 操作 | 执行域 | 函数 | Self 占比 |
| ---: | --- | --- | --- | ---: |
| 1 | 内核锁释放及中断恢复 | 内核 | `_raw_spin_unlock_irqrestore` | 4.49% |
| 2 | 内核内存复制 | 内核 | `rep_movs_alternative` | 3.74% |
| 3 | AES-GCM 解密 | 用户态 | `crypto/internal/fips140/aes/gcm.gcmAesDec.abi0` | 3.33% |
| 4 | 用户态内存复制 | 用户态 | `runtime.memmove` | 3.28% |
| 5 | 内核任务切换 | 内核 | `finish_task_switch.isra.0` | 2.47% |
| 6 | Go 系统调用入口 | 用户态 | `internal/runtime/syscall/linux.Syscall6` | 2.17% |
| 7 | 软中断处理 | 内核 | `handle_softirqs` | 2.07% |
| 8 | 内核内存页清零 | 内核 | `clear_page_erms` | 1.94% |
| 9 | TUN/GRO 校验和累加 | 用户态 | `sgate/internal/vpn.groSumLittleEndian` | 1.31% |
| 10 | 内核虚拟地址有效性检查 | 内核 | `__virt_addr_valid` | 1.24% |

前十项自身耗时占比合计 **26.04%**。原始记录：[Self 排名](../artifacts/vpn-performance/datagram-20261128-round3/tcp-server-flat.txt)、[累计调用路径](../artifacts/vpn-performance/datagram-20261128-round3/tcp-server-cumulative.txt)。

## UDP 模式前十热点

| 排名 | 操作 | 执行域 | 函数 | Self 占比 |
| ---: | --- | --- | --- | ---: |
| 1 | 用户态内存复制 | 用户态 | `runtime.memmove` | 4.01% |
| 2 | 内核锁释放及中断恢复 | 内核 | `_raw_spin_unlock_irqrestore` | 3.75% |
| 3 | Go 系统调用入口 | 用户态 | `internal/runtime/syscall/linux.Syscall6` | 2.00% |
| 4 | 内核内存复制 | 内核 | `rep_movs_alternative` | 1.98% |
| 5 | 内核任务切换 | 内核 | `finish_task_switch.isra.0` | 1.95% |
| 6 | DTLS 防重放窗口位图滑动 | 用户态 | `github.com/pion/transport/v5/replaydetector.(*fixedBigInt).Lsh` | 1.93% |
| 7 | AES-GCM 解密 | 用户态 | `crypto/internal/fips140/aes/gcm.gcmAesDec.abi0` | 1.63% |
| 8 | Go channel/select 调度 | 用户态 | `runtime.selectgo` | 1.47% |
| 9 | UDP 密文入队及缓冲 | 用户态 | `github.com/pion/dtls/v3/internal/net.(*PacketBuffer).WriteTo` | 1.31% |
| 10 | DTLS 入包校验与分派 | 用户态 | `github.com/pion/dtls/v3.(*Conn).handleIncomingPacket` | 1.11% |

前十项自身耗时占比合计 **21.14%**。原始记录：[Self 排名](../artifacts/vpn-performance/datagram-20261128-round3/udp-server-flat.txt)、[累计调用路径](../artifacts/vpn-performance/datagram-20261128-round3/udp-server-cumulative.txt)。

## QUIC 模式前十热点

| 排名 | 操作 | 执行域 | 函数 | Self 占比 |
| ---: | --- | --- | --- | ---: |
| 1 | 内核锁释放及中断恢复 | 内核 | `_raw_spin_unlock_irqrestore` | 3.35% |
| 2 | 用户态内存复制 | 用户态 | `runtime.memmove` | 2.37% |
| 3 | 内核内存复制 | 内核 | `rep_movs_alternative` | 2.13% |
| 4 | AES-GCM 解密 | 用户态 | `crypto/internal/fips140/aes/gcm.gcmAesDec.abi0` | 2.12% |
| 5 | 内核任务切换 | 内核 | `finish_task_switch.isra.0` | 1.84% |
| 6 | Go 系统调用入口 | 用户态 | `internal/runtime/syscall/linux.Syscall6` | 1.60% |
| 7 | TUN/GRO 校验和累加 | 用户态 | `sgate/internal/vpn.groSumLittleEndian` | 1.47% |
| 8 | 内核辅助控制消息封装 | 内核 | `put_cmsg` | 1.35% |
| 9 | Go channel/select 调度 | 用户态 | `runtime.selectgo` | 1.29% |
| 10 | 软中断处理 | 内核 | `handle_softirqs` | 1.09% |

前十项自身耗时占比合计 **18.61%**。原始记录：[Self 排名](../artifacts/vpn-performance/datagram-20261128-round3/quic-server-flat.txt)、[累计调用路径](../artifacts/vpn-performance/datagram-20261128-round3/quic-server-cumulative.txt)。

## WSS 模式前十热点

| 排名 | 操作 | 执行域 | 函数 | Self 占比 |
| ---: | --- | --- | --- | ---: |
| 1 | 内核锁释放及中断恢复 | 内核 | `_raw_spin_unlock_irqrestore` | 3.89% |
| 2 | 用户态内存复制 | 用户态 | `runtime.memmove` | 3.71% |
| 3 | 内核内存复制 | 内核 | `rep_movs_alternative` | 3.38% |
| 4 | AES-GCM 解密 | 用户态 | `crypto/internal/fips140/aes/gcm.gcmAesDec.abi0` | 3.38% |
| 5 | 软中断处理 | 内核 | `handle_softirqs` | 2.47% |
| 6 | Go 系统调用入口 | 用户态 | `internal/runtime/syscall/linux.Syscall6` | 2.45% |
| 7 | 内核任务切换 | 内核 | `finish_task_switch.isra.0` | 2.08% |
| 8 | 内核内存页清零 | 内核 | `clear_page_erms` | 1.77% |
| 9 | 内核系统调用分派 | 内核 | `do_syscall_64` | 1.47% |
| 10 | 内核虚拟地址有效性检查 | 内核 | `__virt_addr_valid` | 0.98% |

前十项自身耗时占比合计 **25.58%**。原始记录：[Self 排名](../artifacts/vpn-performance/datagram-20261128-round3/wss-server-flat.txt)、[累计调用路径](../artifacts/vpn-performance/datagram-20261128-round3/wss-server-cumulative.txt)。

## 完整系统调用路径

下表取累计调用路径中 `entry_SYSCALL_64_after_hwframe` 的 Children 占比。它包含进入内核后的子调用，不能与前面的 Self 行相加，也不能与其子路径相加。

| 模式 | 系统调用路径累计占比 |
| --- | ---: |
| TCP/TLS | 48.60% |
| UDP/DTLS | 39.61% |
| QUIC | 41.51% |
| WSS | 45.14% |

## 后续优化对照

共同关注内存复制、批量 I/O、任务切换及内核同步的总成本，同时沿累计调用栈确认它们属于 socket 收包、TUN 注入还是发送反馈，避免把系统调用入口函数的自身耗时当成全部内核开销。

UDP 还有防重放窗口位图滑动 `fixedBigInt.Lsh`（1.93%）以及密文缓冲入队成本。QUIC 还包含 GRO 校验和累加（1.47%）与辅助控制消息封装（1.35%）。WSS 的 `maskBytes` 约占 0.77%，未进入前十；仅优化掩码不足以解释或消除其完整收发成本。

复测时应保持文件、传输方向、二进制、CPU 绑定、调度器数量和测试负载一致，记录 Go/内核版本、采样参数及网络状态。先在无 profiler 干扰时对比吞吐、进程 CPU 和 CPU 秒/GiB，再单独采样定位变化；优化后复核旧协议互通、DRR 公平调度及完整文件 SHA256。函数级加速和整机收益应分开报告。

## 数据索引

- [四模式前十热点结构化数据](../artifacts/vpn-performance/datagram-20261128-round3/top10-self.json)：完整符号、执行域、排名和占比。
- 单模式 `profile-{tcp,udp,quic,wss}.json`：二进制身份、文件完整性、采样期间用户态/内核态 CPU 时间及原始 perf 报告。
- 单模式 `{tcp,udp,quic,wss}-server-syscalls.csv`：采样期间系统调用计数。
- [第三轮优化记录](vpn.md)：实现、实机吞吐对照、兼容性、公平性和未达标项。

表格已完整固化在本文。`artifacts/` 默认不纳入版本控制；跨机器共享或长期归档时，应一并保存上述原始采样目录。
