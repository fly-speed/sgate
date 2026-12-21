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
