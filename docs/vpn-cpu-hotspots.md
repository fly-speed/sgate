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


## 客户端 Wi-Fi IRQ 与执行布局补测（2026-11-28）

本节是后续单独采集的**客户端 WSS 实机结果**，不改写前面的四模式服务端基线。本次按相同方式从服务端下载客户端 Python HTTP 服务中的同一文件，目标是同时计入 `sgate-client` 与 `irq/170-iwlwifi`，避免只看应用进程而漏记驱动成本。

### 环境与复现结论

- 客户端：`192.168.1.28`，8 个逻辑 CPU，Linux `7.0.0-28-generic`，`iwlwifi`，固件 `36.ca7b901d.0`；到服务端的路由经 `wlp1s0`，有线接口未连接。
- 当前模式 WSS，服务端 `39.97.46.27:8444`，客户端 VPN 地址 `10.79.0.2`。文件为上文的 216219257 字节 `.tar.gz`，HTTP 端口 8000。
- Wi-Fi IRQ 170 的有效处理 CPU 为 0。实际传输时，IRQ 约每秒 900～1400 次；首轮无线统计中重传约占发送包数 0.8%，发送失败计数没有增长。现有证据不能将高 CPU 简化为“中断风暴”。
- IRQ 线程内执行了 NAPI、TCP ACK 处理、ACK 触发的发送及 Wi-Fi DMA/IOMMU 映射回收，因此**发送文件时它仍会明显消耗 CPU**。网卡报告硬件 TX 校验和及 TSO 为关闭/不可启用，通用 GSO/GRO 开启。
- 历史客户端基准仅按 `sgate-client` PID 统计，没有同步记录该 IRQ 的增量；无法据此断言 IRQ 开销是最新版才引入，也没有证据认定某个内核版本发生了回归。

### 采用的优化与边界

有效组合是本机进程设置：

```conf
app_threads = 1
app_cpu_affinity = 0
```

这是**本机实测选择**，没有将 CPU0 写成全局默认。CPU 亲和性与 Go 并行度是两个设置；当前 Go 1.26.1 二进制的兼容默认包含 `updatemaxprocs=0`，只用 taskset 绑定单核不会自动把 Go 调度器数量调整为 1。

原主进程只绑定 CPU0 时虽降低 CPU，却有一次双流完成时间为 36.20/24.36 秒，保护检查已恢复原配置和掩码。随后经用户确认，备份并完整重启客户端，显式应用单调度器与 CPU0；用户在管理页启动 VPN 后完成下面的正式验收。启动日志现在分开记录“绑核时的 GOMAXPROCS”和框架 Init 完成后的实际 GOMAXPROCS，后者已确认是 1。传输后全部线程仍绑定 CPU0。

代码变更仅为启动核验日志及测量工具；握手、记录格式、加密、WSS 8192 字节消息上限、DRR、队列容量和批次上限均保持本轮之前的实现。协议核心源码 SHA256 未变，旧协议兼容结论沿用上文对应提交的交叉验证范围。更换网卡、IRQ 分布、内核或通信模式后，应重新对照，不能将本机收益泛化到所有场景。

### 无采样干扰的正式主进程对比

以下是原主进程 2 次、验收主进程 3 次下载的均值。CPU 100% 表示一个逻辑 CPU；“合计”只指客户端进程与指定 IRQ，不是整机全部 CPU。吞吐按同一脚本计入远端 SSH 命令耗时；额外完整性直测为 **11.54 MiB/s**。CPU 秒/GiB 对 SSH 时延不敏感，是本次主要比较口径。

| 指标 | 原主进程 | 单调度器 + CPU0 | 变化 |
| --- | ---: | ---: | ---: |
| 吞吐 | 11.29 MiB/s | 11.48 MiB/s | +1.7% |
| sgate-client CPU | 25.21% | 13.14% | -47.9% |
| iwlwifi IRQ CPU | 26.10% | 21.70% | -16.9% |
| 客户端 + IRQ CPU | 51.31% | 34.84% | -32.1% |
| sgate-client CPU 秒/GiB | 22.84 | 11.72 | -48.7% |
| IRQ CPU 秒/GiB | 23.61 | 19.35 | -18.1% |
| 客户端 + IRQ CPU 秒/GiB | 46.46 | 31.07 | -33.1% |
| 服务端进程 CPU（未修改服务端） | 18.72% | 19.73% | +5.4% |

客户端与 IRQ 合计 CPU 秒/GiB 下降约 **33.1%**；不是只把 CPU 从 sgate 转移到 IRQ。IRQ 仍约 **21～22%**，尚未降至 20% 以下；服务端均值约 19.73%，单次有 20.25%，不表述为所有时刻都低于 20%。

### 公平调度与完整性

原 DRR 量子、顺序与有界批次未改。每轮两条并发大流量，再插入 30 次 HEAD 短请求；验收两轮共 60 次短请求全部成功，没有超时：

| 测试 | 两条大流量完成时间（秒） | 完成时间比（大/小） | 短请求 P95 |
| --- | --- | ---: | ---: |
| 原主进程 | 31.87 / 35.98 | 1.129 | 703.83 ms |
| 验收第 1 轮 | 36.22 / 35.59 | 1.018 | 1048.06 ms |
| 验收第 2 轮 | 36.78 / 35.15 | 1.046 | 913.94 ms |

双流完成时间更接近，但短请求 P95 仍约 0.91～1.05 秒，高于本组单次基线 0.70 秒；本轮不能宣称尾延迟也得到改善。历史隔离对照的 P95 约 0.80～1.05 秒，说明这部分仍需单独研究；当前数据不足以分离网络波动与布局的影响。验收保护沿用双流完成时间比小于 1.15、短请求 P95 不超过本组基线 1.5 倍的检查，这不是通用的延迟 SLA。

完整文件 SHA256 为 `4656ae8966b9863354b0b418154a060d32cd6866df89109e4890d1d0e5c12c46`，大小 216219257 字节，校验通过。最终 VPN 单元/竞态测试、亲和性子进程测试、Linux 正式启动核验及 Windows 交叉编译通过；本轮没有重新跑包含 `internal.bak` 的全量长测试。

### 正式验收进程的剩余前十热点

两份独立榜单均使用 `task-clock`、199 Hz、frame-pointer 调用栈，`--percentage relative --no-children`；百分比分母分别是应用进程和 IRQ 线程 CPU 样本，不能横向相加。此次约 690 个应用样本及一千个 IRQ 样本适合定位主要路径，不适合判定不足一个百分点的候选收益。采样及系统调用 tracepoint 存在额外开销，没有混入前面的无采样均值。

**sgate-client：**

| 排名 | 操作 | 函数 | Self |
| ---: | --- | --- | ---: |
| 1 | AES-GCM 加密 | `crypto/internal/fips140/aes/gcm.gcmAesEnc.abi0` | 4.93% |
| 2 | Go 系统调用封装 | `internal/runtime/syscall/linux.Syscall6` | 4.78% |
| 3 | 内核任务切换 | `finish_task_switch.isra.0` | 4.49% |
| 4 | 用户态内存复制 | `runtime.memmove` | 4.06% |
| 5 | 内核系统调用分发 | `do_syscall_64` | 3.48% |
| 6 | 锁释放及中断恢复 | `_raw_spin_unlock_irqrestore` | 3.04% |
| 7 | TUN/GSO 校验和 | `golang.zx2c4.com/wireguard/tun.checksumNoFold` | 2.75% |
| 8 | 内核内存复制 | `rep_movs_alternative` | 2.32% |
| 9 | 内核页初始化 | `kernel_init_pages` | 2.17% |
| 10 | WSS 客户端掩码 | `github.com/gorilla/websocket.maskBytes` | 1.88% |

**irq/170-iwlwifi：**

| 排名 | 操作 | 函数 | Self |
| ---: | --- | --- | ---: |
| 1 | 缓存行刷新（调用链包含 DMA/IOMMU） | `clflush_cache_range` | 6.86% |
| 2 | 锁释放及中断恢复 | `_raw_spin_unlock_irqrestore` | 5.09% |
| 3 | IOMMU 页表解除映射 | `__unmap_range` | 2.84% |
| 4 | I/O 虚拟地址转换 | `__iova_to_phys1.isra.0` | 2.25% |
| 5 | IOMMU 页表叶节点映射 | `__map_range_leaf` | 2.25% |
| 6 | 无线发送队列出队 | `ieee80211_tx_dequeue` | 1.76% |
| 7 | IOMMU 页表映射 | `__map_range` | 1.57% |
| 8 | 内核校验和 | `csum_partial` | 1.57% |
| 9 | 内核内存清零 | `memset_orig` | 1.37% |
| 10 | Intel VT-d 映射 | `vtdss_map_range` | 1.37% |

IRQ 累计路径中，`iwl_pcie_napi_poll` 约 91.67%、`tcp_write_xmit` 约 39.47%、`dma_unmap_page_attrs` 约 16.45%、`iommu_dma_map_phys` 约 15.38%；存在父子包含关系，不相加。DMA 映射/回收及缓存刷新仍是剩余的重要驱动成本，应用队列/加密优化不能直接消除它们。

同一事件的隔离对照中，sgate 在 CPU1 时 `native_queued_spin_lock_slowpath` Self 为 8.96%，与 IRQ 同在 CPU0 时低于报告 0.5% 的显示阈值。30 秒窗口 read 次数 47443→45851、write 51205→52372、上下文切换 43236→62631：**收益不能归因为系统调用次数大幅减少**。可确认锁等待显著下降；CPU 频率未固定，缓存、频率及执行布局的贡献没有完全分离，也不将 CPU 时间下降等同于同幅度的指令或能耗下降。

### 未采用的代码候选

- 客户端复用服务端的 TLS 记录 LOWAT：没有稳定的 CPU/GiB 净收益，已撤回。
- TLS 下方 32 KiB 密文预读：CPU/GiB 没有改善，CPU0 组吞吐还有波动，已撤回。
- 将 `TCP_NOTSENT_LOWAT` 扩展到客户端并测试 4K/16K/32K：IRQ 数字可下降，但应用 CPU 增加，总 CPU/GiB 没有下降；32K 的一次双流完成时间为 21.35/36.30 秒。未采用，也未保留新的客户端配置项。实验补丁和原始数据只存于忽略的 artifacts，未混入生产协议代码。

### 复测与回滚

测量工具新增可重复的 `--client-irq-thread` 参数，分别输出 IRQ、应用+IRQ、主机 busy/softirq 计数，并检测 IRQ PID 改变。主机 softirq 统计与 IRQ 线程可能有统计重叠，不能再次加到应用+IRQ之上：

```sh
python3 scripts/benchmark-vpn-ssh.py \
  --client zsx@192.168.1.28 --server zsx@39.97.46.27 \
  --url http://10.79.0.2:8000/messenger365-2.3.0-update-all-ubuntu24-amd64.tar.gz \
  --client-irq-thread irq/170-iwlwifi --measure-server --runs 3 \
  --output artifacts/vpn-performance/client-wifi-20261128/recheck.json
```

原配置和原二进制保存在客户端 `/opt/soft/sgate/conf/sgate-client.cf.before-wifi-singlep-20261128` 与 `/opt/soft/sgate/sbin/sgate-client.before-wifi-singlep-20261128`；配置备份权限为 0600。回滚需要按现有服务脚本完整停止、恢复两份备份并重新启动，随后在管理页手动启动 VPN。没有更改全局 IRQ、内核启动参数、其他应用或服务端进程。

原始记录目录为 `artifacts/vpn-performance/client-wifi-20261128/`（不提交 Git），关键文件包括 `production-before.json`、`production-singlep.json`、两轮 `production-singlep-fairness-*.json`、`production-singlep-integrity.json`、`accepted-{client,irq}-{flat,cumulative}.txt`、`accepted-syscalls.csv`、`summary.json` 和最终进程审计。原始 perf 文件同时保留在客户端对应 artifacts 目录。
