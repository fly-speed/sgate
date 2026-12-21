# 组网外层传输对照实验

`SGATE_MESH_QUIC_CC=bbr` 选择本地 quic-go 分支中的实验性 BBRv1 风格发送控制器。未设置时采用构建默认值，普通构建为组网 CUBIC，普通 VPN 客户端不使用该开关。配置仅在创建 QUIC 配置时读取，既有连接不会动态改变，连接双方可以分别选择。该开关也不改变 TCP 与 QUIC 的端点顺序。

## 隔离测试程序

在仓库根目录编译，使用独立的私有实验目录。双方需要同一套一次性测试证书和密钥，测试后销毁。不要复用服务节点、VPN 或业务 CA 的凭据。

```sh
umask 077
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -mod=mod -c -ldflags='-s -w' -o bench ./internal/vpn
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=sgate-lab.invalid \
  -addext subjectAltName=DNS:sgate-lab.invalid -keyout lab.key -out lab.pem
```

服务端证书和客户端证书均由一次性证书验证。只在指定测试地址上运行，发送端必须支持 Linux BBR。每轮创建新进程，接收方先启动。将下例 192.0.2.1 改为接收机测试地址，模式依次使用 cubic、bbr、tcp。每轮结束后等待两端退出再开始下一轮。

```sh
export SG_CC_MODE=bbr SG_CC_TIME=18 SG_CC_ADDR=192.0.2.1:28447
# 接收机
SG_CC_ROLE=rx ./bench -test.run='^TestMeshCCLab$' -test.timeout=35s
# 发送机
SG_CC_ROLE=tx ./bench -test.run='^TestMeshCCLab$' -test.timeout=35s
```

QUIC 使用实际 meshQUICConfig 和两条独立可靠流。TCP 使用两条 TLS 连接，逐 socket 指定 BBR。下载测量接收方 18 秒内的有效字节。另一路每 20 ms 发送 32 字节回显，最后 2 秒只等待回复。记录已返回请求的 P99 与未返回数。CPU 采用两端各自进程的用户态和系统态 CPU 时间除以墙钟时长，100% 为一颗逻辑核。未计入其他内核线程、数据回放程序和完整 VPN 的开销。

## 固定轨迹

采集时用共同商定的未来 Unix 秒数作为 START。UDP 接收程序仅记录来自指定 IP 的测试报文。发送总量为 8192 个 1200 字节的 UDP 报文，每秒 720 个。仅在双方测试端口空闲时运行。

```sh
python3 sample.py rx SENDER_IP START > bits
python3 sample.py tx RECEIVER_IP START
```

在支持 BBR、TUN 的 Linux 实验机上，将 bits、bench、lab.key、lab.pem 和 replay.py 放入同一测试目录，先确认脚本来源和内容，再执行以下命令。由管理员启动以创建两个临时网络命名空间，收发进程以原用户运行。命名空间随进程退出销毁。

```sh
sudo python3 -I replay.py 18 bits
```

脚本为每个方向独立模拟 10 Mbit/s 和单程 90 ms 传播时延。前 8 个长包豁免，从第 9 个起，对发送端长度至少 1000 字节的 IP 包按序号循环套用 bits，1 表示丢弃。三个起点分别为 0、序列长度的三分之一和三分之二。相同轮次的三种协议共享相同掩码。短包、反向 ACK 和时延抖动没有按公网重放。各算法发送包数不同，因此实际丢弃比例可能不同。不传 bits 时只使用合成序列。

## 第二阶段对照

在同一隔离目录保留第一阶段构建的可执行文件 `baseline`，将第二阶段构建命名为 `bench`。两版使用同一套一次性实验凭据。执行 `sudo python3 -I replay.py 18 bits phase2`。三个轮次按 old/bbr/tcp、tcp/old/bbr、bbr/tcp/old 顺序轮换。old 和 bbr 的进程日志都显示 bbr，按每组末尾的 TRACE 行区分。只做一次新版冒烟测试可将 phase2 换为 smoke。

新版仅对选择 BBR 的 QUIC 连接启用。普通丢包由在途记账扣除，ECN、持续高损失或 RTT 明显增长时再收紧窗口。稳态依据交付带宽和丢包估计调整发送间隔。新激活的流与持续积压的流轮流优先发送，尽量将小帧与大包分开。这里按流的活跃状态调度，同一流内部仍按字节顺序交付。

## 由服务管理器启动时持久选择 BBR

若服务管理器不传递环境变量，可将组网默认算法写入本次构建。普通构建仍默认 CUBIC。升级替换二进制时需要沿用对应构建参数。

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -mod=mod -trimpath \
  -ldflags "-X sgate/internal/vpn.meshQUICDefaultCC=bbr -X sgate/internal/buildinfo.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o sgate-server ./cmd/sgate-server
```

查看服务启动日志中 `mesh QUIC` 的 `bbr=true cubic=false`，同时核实对应邻居的 authenticated 连接使用 quic。显式设置 `SGATE_MESH_QUIC_CC=cubic` 可覆盖构建选择。这个选择作用于本机所有组网 QUIC 连接，不改变端点顺序，普通 VPN 接入连接不受此开关影响。

### BBR 长连接采样

在进程启动前设置 `SGATE_QUIC_BBR_TRACE=10m`，用 `grep 'bbr_sample ts=' logs/sgate-server.log` 提取记录。常规构建默认关闭。诊断构建可用链接参数 `-X github.com/quic-go/quic-go/internal/congestion.bbrTraceDuration=30m` 设置默认时间，环境变量优先，`0s` 关闭。时限从进程启动算起，最长一小时，进程重启重新计时。仅对使用该 BBR 实现的连接有效。

- `ts` 是 Unix 毫秒。按进程和本地序号 `id` 分组，重启后序号会复用。记录不含对端地址、凭据或业务载荷。存在多个邻居时，结合负载起止时间和字节增量确认目标。
- `ev=ack` 在处理 ACK 时采集，活跃时约每 500 ms 一次，稀疏时约每 5 秒一次，没有 ACK 时无采样。`attempt/result` 是恢复判定前后快照，检查 `mode` 是否真的变化。零星组网流量也可能触发判定。
- `bw/sustained/pace/cache` 分别为峰值交付估计、较长窗口交付估计、目标发送速率和历史交付参考，单位 B/s。`cwnd/flight` 单位 B，`min_us/rtt_us` 是最小和平滑 RTT，`idle_ms/cache_ms` 是距最近大流量和缓存更新时间，-1 表示无记录。
- `loss` 为平滑判失比例，`recovery/cut` 标识恢复及窗口限制，`batch` 是目标批量的 MTU 数。用同一连接的 Δlost / (Δacked + Δlost) 估算区间 QUIC 判失字节占比，乱序也可能触发判失。不能据此推断公网物理丢包率或应用层丢包率。

## Linux 内层 TCP 对照

Linux 上使用 QUIC-BBR 可靠流的直连节点会为新建的内层 TCP 连接选择拥塞控制。首次测得 RTT 至少 140 ms 且还没有足量判失样本时预选 CUBIC。每个有效区间至少发送 64 个 QUIC 包，RTT 至少 100 ms 且判失比例达到 3% 时选择 CUBIC。连续 8 个有效区间的判失低于 1% 或 RTT 低于 80 ms 时撤销选择，恢复主机默认算法。空闲区间不计。已连接的 TCP 套接字保持原算法。判失包含可能的乱序。

高延迟路径上的 ACK 窗口上限随交付速率调整，自动选择 CUBIC 且 RTT 至少 120 ms 时，以 384 KiB 与 2.5 个 RTT 的交付量中较大者作为上限，仍受实际接收窗口和排队预算限制。保留已经通告的窗口右边界。

对使用 QUIC 可靠流的直连节点，可在**文件发送端**设置环境变量 `SGATE_MESH_QUIC_INNER_CUBIC_PEER=server-b`，值为一个已加入组网的对端节点 ID。默认关闭。该实验参数在 VPN 启动时读取，仅对本机发往该节点 VPN IP 的新 TCP 连接选择 CUBIC。外层 QUIC 控制器、全局 TCP 参数、接收窗口和公网路由保持原设置。已有 TCP 连接需要重新建立才能比较。

只在 Linux TUN 上维护由 sgate 管理的 /32 路由，已有第三方主机路由会跳过。直连撤销后由路由维护任务清理，降级到外层 TCP 时使用原有 TCP 策略。删除环境变量并重启 VPN 后恢复自动策略。用 `ip route get 10.77.2.1` 检查相应地址的 congctl，再用 `ss -ti` 确认实际连接算法。

建议固定文件与短请求负载，交替对比默认、实验和恢复后的表现，并同时记录外层 UDP 字节差、内层 RTT、重传、发送积压和 CPU。内层 CUBIC 可能扩大在途量并提高排队延迟，避免仅凭单次峰值决定长期启用。

## P0 判失与恢复实验

组网 QUIC-BBR 的 1-RTT 包号判失阈值仍默认为 20。对持续高损失、低乱序的实验链路，设置 `SGATE_MESH_QUIC_BBR_REORDER=8` 可提前补发。进程内所有组网 BBR 连接共享该配置，突发实验中存在高排队延迟，暂不推荐全网默认启用。允许范围 3～64，空值或无效值使用默认值。连接创建时读取。该值表示最大已确认包号与未确认包号的差。时间判失仍独立生效。CUBIC 组网沿用 20，普通客户端 VPN 保持原配置。阈值过低在高乱序环境可能增加误判。通过 mesh QUIC 的 ReorderingThreshold、ReorderingLoss 和 TimeLoss 核对。

按上面的隔离实验步骤准备 bench 和临时证书。使用同一份由 0 和 1 组成的 bits 文件，1 表示丢弃。依次执行以下命令。

```sh
sudo python3 -I replay.py 14 bits p0
sudo python3 -I replay.py 10 bits burst
```

p0 按三种顺序交替运行 q3、q5、q8、q20 和 tcp，每组起点偏移轨迹长度的三分之一。burst 忽略 bits 的判失内容，在第 64 个大包之后约 4 秒连续丢弃 12 个大包。只对发送方向至少 1000 字节的 IP 包注入丢失。两个方向各 10 Mbps、单程传播 90 ms，等待队列无显式长度上限。适合比较相同条件下的算法表现，不直接预测完整 VPN 性能。

SG_CC_DETAIL=1 启用 500 ms 采样。MODEL 各列为半秒序号、拥塞窗口字节、在途字节估计、平滑 RTT 微秒、累计判失或重传。TCP 在途估计使用 unacked × MSS，包含 SACK 等影响。READ 为半秒序号与累计已交付字节。LOSS 为 QUIC 包号判失、时间判失、PTO 和流控阻塞计数。实验程序可用 SG_CC_THRESHOLD 指定 BBR 阈值。

## P1 配对实验

准备两个 Linux 测试程序，均使用同一 Go 工具链和相同构建参数。baseline 来自 P0，bench 来自当前工作区。使用一次性凭据和已采集的 bits 序列。在有网络命名空间与 TUN 支持的隔离 Linux 主机上执行以下命令。

```sh
sudo python3 -I replay.py 12 bits p1 >run
```

base8 与 q8 均为 QUIC-BBR 和包号判失阈值 8，分别使用 baseline 和 bench。每轮切换两者的执行顺序，轮间改变轨迹偏移，默认 3 轮共 24 次。每次都创建新的命名空间。CASE 标明场景。QUEUE 后为模拟队列溢出丢弃总数、下行额外加延迟的包数、下行峰值排队毫秒数。TRACE 只统计注入的原始轨迹损失，不含溢出。解析时需要检查双方进程退出码、TUN 写入错误和未返回探针。

- finite 使用 60 ms 的双向串行化队列预算，超过时丢弃当前包。
- mixed 在 finite 基础上对每第 20 个下行大包附加 15 ms 传播延迟，已丢弃的包不再处理。
- loss 仅按 bits 注入缺失，保留无上限排队作为对照。
- burst 只注入 12 个连续大包缺失，不叠加 bits 丢包。通过对比排队与在途峰值，区分重传阻塞和发送过量。

测试只衡量外层传输，不涉及真实节点间的生产连接。没有指定 P1 模式时不注入上述有限队列和延迟。

### P1 与动态启动增益候选版的 CPU 采样

在隔离 Linux 实验目录中使用包含调试符号的 Go 测试程序，分别命名为
`baseline` 和 `bench`。沿用上述证书和 bits 文件。单独执行
`sudo python3 -I replay.py 24 bits profile` 和
`sudo python3 -I replay.py 24 bits profile-new`。两次都使用有限队列和
7701 起点，输出 base8 或 q8 前缀的 pprof，0 为接收，1 为发送。
例如 `go tool pprof -top ./baseline base8-0.pprof`。
计时实验使用 `sudo python3 -I replay.py 12 bits p1`，不要启用 CPU 采样。
使用 `sudo python3 -I replay.py 12 bits queue-pairs` 可仅运行有限队列及附加乱序两种场景，共 12 次。

### P3 可靠流与调度事件

从仓库根目录执行。分别在 P1 和候选源码上生成覆盖文件，以下命令中 P1 使用
`diag-base8`，候选使用 `diag-q8`。覆盖文件只编入诊断二进制。不要将它们用于计时。
普通构建不含 trace_overlay 的事件钩子。

```sh
work=$(mktemp -d)
python3 scripts/mesh-cc/trace_overlay.py "$work"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -mod=mod -overlay="$work/overlay.json" -c -o "$work/diag-base8" ./internal/vpn
```

在隔离实验目录中与 bits、实验用 lab.key 和 lab.pem 一同放置诊断程序。
Go 运行时跟踪只用于测试进程。使用可信临时目录，保留执行用户的文件写入权限。
解析命令可在取回 trace 和日志之后于本地执行，需使用对应 Go 版本。

```sh
sudo python3 -I replay.py 12 bits trace-base >base8.log
sudo python3 -I replay.py 12 bits trace-new >q8.log
for mode in base8 q8; do
  for side in 0 1; do
    go tool trace -d=parsed "$mode-$side.trace" > "$mode-$side.dump"
  done
  python3 /path/to/scripts/mesh-cc/analyze_trace.py . "$mode" 12
done
```

分析程序按接收端 START 对齐两进程，输出 Go 协程从 Waiting 转到 Runnable 再获调度的次数、
等待时间分位数、ACK 接收间隔、STREAM 帧从判失到重新打包的时间及下载缺口。
缺口 CSV 的 repack_count 按起始偏移匹配，包含缺口暴露前已重新打包的同偏移帧。
不能据此确定网络上哪一份副本填补缺口。BRIDGE 给出模拟交付次数、迟到 P99（微秒）
及最迟一次的主机时间戳（纳秒）和迟到时间（微秒）。不要将诊断吞吐与无采样的计时结果混合。

### P4 对齐 QUIC 包号、字节偏移和网桥决策

使用 P3 的两个临时诊断程序编译步骤和相同实验目录，按版本分别生成
`diag-base8` 与 `diag-q8`。若在 P3 接收端工作区生成 P1 跟踪程序，
可给 trace_overlay.py 的输出目录参数后追加 P1 原始 receive_stream.go 路径。
此覆盖项仅替换接收流源码，其他传输文件仍须为 P1。计时用的 baseline 和
bench 均不加载 overlay，也不传入 SG_CC_TRACE、SG_CC_WIRE 和 SG_CC_PROFILE。

```sh
sudo python3 -I replay.py 12 bits wire-base >trace-base8.log
sudo python3 -I replay.py 12 bits wire-new >trace-q8.log
for m in base8 q8;do
  for i in 0 1;do
    go tool trace -d=parsed "$m-$i.trace" > "$m-$i.dump"
  done
  grep -v '^WIRE ' "trace-$m.log" > "$m.log"
  python3 /path/to/scripts/mesh-cc/analyze_wire.py . "$m" 12
  python3 /path/to/scripts/mesh-cc/analyze_trace.py . "$m" 12
done
```

仅适用于本实验的 IPv4 无分片单连接回放。wire-base 和 wire-new 采用相同的
mixed 场景和起点 12000。采集器只记录事件元数据。短头 QUIC 流包按完整
UDP 负载的长度与 CRC32 对齐，匹配到多个网桥事件或不同发送包时中止。
接收侧独立读取 QUIC 包号以及发端 ACK 覆盖范围。只将网桥明确记录的
trace_drop、queue_drop 计作实际丢弃；unconfirmed 保留为未知。
按接收端 START 对齐 12 秒发送窗口，允许使用窗口后的 ACK 和收包记录。
分片使用字节区间回溯原包，重打包使用同偏移及长度的 repair/repairpart 事件。
若修改实验以支持新类型的冗余发送或帧合并，需要同步核对归类规则。

CSV 按 STREAM 帧输出，一包可有多帧。统计包数请按 pn 去重。时间均为同宿主
Unix 纳秒。packed_ns 为打包，bridge_ns 为网桥读出，decision_ns 为丢弃或
写入对端 TUN 返回后的记录时刻，received_ns 为接收端收包时间，lost_ns 为判失，
ack_ns 为首次处理覆盖该包号的 ACK。接收端可能在网桥写调用返回前已经收到数据。

### P1、P4b 与候选版三方对照

在同一隔离目录放入 baseline（P1）、p4b（P4b）、bench（候选版）、bits
及测试证书。执行 `sudo python3 -I replay.py 12 bits queue-triples`。
base8、p4b、q8 分别对应三个二进制，均使用 BBR 阈值 8。
每个轨迹起点分别回放 finite 和 mixed，每个场景轮换首个版本。
诊断另放入 diag-base8、diag-p4b、diag-q8，分别使用 wire-base、
wire-p4b、wire-new，起点均为 12000。诊断结果不能混入无跟踪计时。

analyze_trace.py 还会为每端写入 <mode>-<side>-wakes.csv，side 0 为接收、1 为发送。
计数按上一次进入等待的栈中首个 QUIC、sgate 或跟踪函数归类，其他计入 other。
这表示从何处恢复运行，不能直接据此断言哪个事件唤醒了协程。

### Linux 组网套接字，四版本对照

在 Linux amd64 私有测试目录放入测试证书、bits 和四个同一测试框架编译的
测试程序 baseline、p4b、p5、bench，依次映射到 base8、p4b、p5、q8。
所有版本的 TestMeshCCLab 都必须支持 SG_CC_MESH_SOCKET。
执行 `sudo python3 -I replay.py 12 bits mesh-quad`。需要逆序时用
mesh-quad-reverse。每个场景在 0、6000、12000 三个序号起点轮换顺序。
客户端使用 dialMeshQUIC，监听端使用 meshFastSocket 的 IPv4 路径。
本测试方向是主动连接方发送大流，监听端接收。不能与旧版直接使用
quic.ListenAddr 和 quic.DialAddr 的绝对速度混算。

用相同框架构建 diag-p5、diag-q8，两次分别指定 mesh-wire-p5、mesh-wire-new
采集独立跟踪并将输出重定向到 trace-p5.log、trace-q8.log。解析规则同上。
