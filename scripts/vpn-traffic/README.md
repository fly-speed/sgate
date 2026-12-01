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
