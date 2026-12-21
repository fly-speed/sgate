# 组网外层传输对照实验

`SGATE_MESH_QUIC_CC=bbr` 选择本地 quic-go 分支中的实验性 BBRv1 风格发送控制器。未设置时保持组网 CUBIC，普通 VPN 客户端不使用该开关。配置仅在创建 QUIC 配置时读取，既有连接不会动态改变，连接双方可以分别选择。该开关也不改变 TCP 与 QUIC 的端点顺序。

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
