# Paired VPN throughput measurement

Build the bounded, bidirectional TCP/SHA-256 helper for each test machine:

```sh
GOOS=linux GOARCH=amd64 go build -o sgate-traffic-linux ./scripts/vpn-traffic
GOOS=windows GOARCH=amd64 go build -o sgate-traffic.exe ./scripts/vpn-traffic
```

On the Linux peer, run `./sgate-traffic-linux -listen :29101` while measuring.
This is a temporary test listener, without application authentication; restrict
its reachability to the test machines and stop it afterwards. Each connection
accepts at most 64 MiB per direction, with a two-minute deadline. No payloads
are written to disk. Both directions must match the expected SHA-256.

On Windows, run the alternating benchmark, replacing both addresses:

```powershell
./scripts/benchmark-vpn-p2p.ps1 -BareTarget '[physical-ipv6]:29101' -BareSource 'local-physical-ipv6' -VpnTarget '10.89.16.1:29101' -TrafficBinary './sgate-traffic.exe' -VpnProcess 'sgate-lab' -VpnLog './client.log'
```

Bind the bare test with `-BareSource` to the IP from `data_local_endpoint`.
The helper records actual local and remote endpoints. Use the same physical
destination and address family as `data_endpoint` when
present, otherwise the ICE endpoint. A native LAN TLS socket can retain its
address while ICE renominates another address on the same interface. Inspect
`tcp_state` as well as the UDP `state`. Warm up P2P first and retain the chosen
candidates, direct/relay counters, RTT/loss, CPU, and process identities. A
mixed direct/relay sample is not a pure P2P result. The script uses five rounds,
16 MiB in each direction, and reverses bare/VPN order on alternate rounds.
It preserves each completed sample in JSON and aborts on integrity errors or
a process restart. Compare paired ratios and median throughput by direction;
report the full spread instead of selecting the fastest sample. TCP timings
include application delivery and checksum acknowledgement.

The 90% objective requires repeated measurements on the target physical LAN.
A loopback microbenchmark or public-cloud bandwidth cap cannot establish it.

Summarize every paired round, including the spread and path counters:

```sh
python3 scripts/analyze-vpn-p2p.py p2p-benchmark.json --output p2p-summary.json
```

The analyzer checks payload integrity, complete paired rounds, equal byte counts,
observed address families, physical destinations, and physical sources when
endpoint metadata is present. It reports a throughput
threshold separately from the limitations; a mixed-path or changing-candidate
run must not be presented as a pure-P2P overhead measurement.

分析结果中的 `median_p2p_acceptance_passed` 要求至少五轮完整配对，同时满足两个方向的中位数之比及配对比值中位数 ≥90%，并有完整路径、固定物理源/目的及地址族、稳定会话、双向直连业务计数增长、主中转静默和直连队列无溢出的证据。缺失状态或仅有速度数字不算通过。`all_pairs_p2p_acceptance_passed` 还要求每一对样本均 ≥90%；中位数通过仍不能代表持续或所有网络都达标。旧日志缺少会话 generation 时仍可查看各项统计，但综合验收不会通过。

分析器回归：`PYTHONDONTWRITEBYTECODE=1 python3 scripts/test-analyze-vpn-p2p.py`。使用管理 API 采样时应复用认证会话，避免每次采样重新登录而触发登录限流；不得为测速关闭限流。
