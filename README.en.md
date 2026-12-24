# sgate

**TCP port forwarding · IPv4 VPN · Multi-site server mesh**

[简体中文](README.md) · [Website](https://sgate.cc/) · [Releases](https://github.com/fly-speed/sgate/releases/tag/v2.0.1) · [GitHub](https://github.com/fly-speed/sgate) · [Issues](https://github.com/fly-speed/sgate/issues) · [Apache-2.0](LICENSE)

sgate is an open-source networking toolkit written in Go. Use it to reach a development machine in the office, connect remote teammates by VPN IP, or link servers across cloud providers into a routed IPv4 network. Both the client and the server include a web console.

| What you need | Start with | How applications connect |
| --- | --- | --- |
| Access to SSH, a database, or an internal website | [TCP forwarding](#proxy) | Connect to a mapped port without changing system routes |
| Private network access for multiple applications, or a direct link between two devices | [Client VPN](#vpn) | Use VPN IPs and let the operating system route traffic into the tunnel |
| Connectivity across offices, clouds, and their VPN clients | [Server mesh](#mesh) | Give each site a subnet and connect nodes directly or through authorized relays |

Run `sgate-client` and `sgate-server` in proxy-only mode, with both proxy and VPN enabled, or in VPN-only mode. The corresponding `vpn-mode` values are `disabled`, `both`, and `only`. Fresh installations start with VPN disabled. The mesh is an optional feature of the VPN server.

## Download and install v2.0.1

Choose your operating system and processor. Save the archive and the SHA256 file from the same row in one folder. Verify the checksum before extracting.

| Platform | Architecture | Package | Checksum |
| --- | --- | --- | --- |
| Ubuntu · Client and server | Intel / AMD x64 | [amd64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-amd64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-amd64.tar.gz.sha256) |
| Ubuntu · Client and server | ARM64 | [arm64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-arm64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-ubuntu-arm64.tar.gz.sha256) |
| macOS · Client and server | Intel Mac | [amd64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-amd64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-amd64.tar.gz.sha256) |
| macOS · Client and server | Apple Silicon | [arm64.tar.gz](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-arm64.tar.gz) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-2.0.1-macos-arm64.tar.gz.sha256) |
| Windows · Client only | Intel / AMD x64 | [amd64.zip](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-amd64.zip) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-amd64.zip.sha256) |
| Windows · Client only | ARM64 | [arm64.zip](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-arm64.zip) | [SHA256](https://github.com/fly-speed/sgate/releases/download/v2.0.1/sgate-client-2.0.1-windows-arm64.zip.sha256) |

[SHA256SUMS](https://github.com/fly-speed/sgate/releases/download/v2.0.1/SHA256SUMS) · [Release notes](https://github.com/fly-speed/sgate/releases/tag/v2.0.1) · [Installation and first sign-in](https://sgate.cc/docs.en.html#install)

Run these commands in the download folder with Bash and OpenSSL installed. The examples use Ubuntu x64 and Apple Silicon. For other architectures, change the filename on the first line.

**Ubuntu**

```sh
file=sgate-2.0.1-ubuntu-amd64.tar.gz
sha256sum -c "$file.sha256" &&
  tar -xzf "$file" &&
  cd "${file%.tar.gz}" &&
  PREFIX="$HOME/.local/sgate" ./install.sh all
```

**macOS**

```sh
file=sgate-2.0.1-macos-arm64.tar.gz
shasum -a 256 -c "$file.sha256" &&
  tar -xzf "$file" &&
  cd "${file%.tar.gz}" &&
  PREFIX="$HOME/.local/sgate" ./install.sh all
```

These commands install both roles under `~/.local/sgate`. Replace `all` with `client` or `server` for one role. For a system installation, replace the last line with `sudo ./install.sh all` to use `/opt/soft/sgate`. Installation generates keys locally. Upgrades preserve existing settings and keys. Start the programs manually.

**Windows**

Open PowerShell in the download folder. On ARM64 devices, change `amd64` to `arm64` in the filename. If verification fails, stop and download again.

```powershell
$file = "sgate-client-2.0.1-windows-amd64.zip"
$expected = ((Get-Content "$file.sha256" -Raw) -split '\s+')[0]
if ((Get-FileHash $file -Algorithm SHA256).Hash -ne $expected) {
    throw "SHA256 mismatch"
}
"SHA256 OK"
```

After `SHA256 OK`, extract the ZIP into a new private folder. Open the extracted client folder, run `install.cmd` once to initialize the local key, then launch `bin\sgate-control.exe`. VPN access requires administrator privileges. Keep `wintun.dll` beside the executable. Import a server profile or configure matching credentials in the web console.

> **Before starting the server**, check `app_cpu_affinity` and `app_timer_slack_us` in `conf/sgate-server.cf`. The 2.0.1 template enables Linux-specific settings. On macOS, set them to `-1` and `0`, respectively. On Linux, use `-1` for CPU affinity if logical CPU 2 is unavailable. Check the management listeners as well. The address `0.0.0.0` binds to all IPv4 interfaces.

<a id="proxy"></a>
## TCP forwarding from a local application to a backend

With **local port forwarding**, the client listens on a local port and the server connects to the destination. For **reverse forwarding**, the server listens and the client reaches a private service through an existing tunnel. This works when the client cannot accept inbound connections from the internet. Authorize the reverse mapping on the server account and enable `allow_reverse` on the corresponding client mapping. See the [reverse account example](samples/sgate-reverse-accounts.json).

![TCP forwarding and routed VPN traffic](docs/images/sgate-paths.en.svg)

The walkthrough uses loopback addresses, Python 3, and both sgate processes on one machine. Leave the VPN disabled. Start with a fresh installation and check that the example ports are available.

```text
curl → 127.0.0.1:19000 → sgate-client → WS :18081/tunnel → sgate-server → 127.0.0.1:18080
```

### 1. Configure both processes

Edit the following files under the installation directory. Set `password` to the same strong password on both sides. Processes in one installation can share `conf/sgate.key`. For separate installations, transfer the proxy key securely.

| File | Setting | Local example |
| --- | --- | --- |
| `conf/sgate-server.cf` | `master_service` | `127.0.0.1\|18081` |
| Same file | `target`, `allowed-targets` | Set both to `127.0.0.1:18080` |
| `conf/sgate-client.cf` | `master_service` | `127.0.0.1\|19000` |
| Same file | `admin_listen` | `127.0.0.1:19081` |

A fresh `conf/sgate-proxies.json` contains an empty array. Replace it with the following JSON. If you already have mappings, append the object to the existing array.

```json
[
  {
    "listen": "127.0.0.1:19000",
    "server": "ws://127.0.0.1:18081/tunnel",
    "addr": "127.0.0.1:18080"
  }
]
```

Applications connect to `listen`. The client dials the tunnel endpoint in `server`. The server resolves and connects to `addr` from its own network. Add a mapping for each additional destination. Across hosts, configure a trusted TLS certificate, use WSS or QUIC, and restrict `allowed-targets` to the services you need.

### 2. Start and verify

Run each numbered group in its own terminal. Press Ctrl+C in each terminal to stop the foreground processes.

```sh
# 1
demo=$(mktemp -d)
printf 'sgate OK\n' > "$demo/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$demo"

# 2
cd "$HOME/.local/sgate"
./sbin/sgate-server -alone -f "$PWD/conf/sgate-server.cf"

# 3
cd "$HOME/.local/sgate"
./sbin/sgate-client -alone -f "$PWD/conf/sgate-client.cf"
```

Run this command in a fourth terminal. A response of `sgate OK` confirms that the request reached the backend through the tunnel.

```sh
curl --noproxy '*' http://127.0.0.1:19000/
```

### 3. Open the web consoles

| Role | Local walkthrough | Local URL with original ports | Initial setup token |
| --- | --- | --- | --- |
| Server | http://127.0.0.1:18081/admin/ | http://127.0.0.1:8081/admin/ | `conf/admin-server-setup.token` |
| Client | http://127.0.0.1:19081/ | http://127.0.0.1:9081/ | `conf/admin-client-setup.token` |

On first start, follow the log messages to find each token and create a separate administrator for each console. Web administrators, proxy accounts, and VPN accounts use separate credentials. The server console shares the proxy listener. Restrict remote management access, use HTTPS, and preserve the `/admin/` path when using a reverse proxy. [Nginx guide in Chinese](docs/web-admin-nginx.md)

<a id="vpn"></a>
## IPv4 VPN for client connectivity

The VPN uses a virtual network interface to carry IPv4 traffic. Route selected networks through the tunnel or configure internet egress. The processes need permission to create interfaces and manage routes and DNS. Choose a VPN subnet that does not overlap the local LAN.

![One VPN server assigning virtual addresses to three clients and relaying traffic](docs/images/sgate-vpn-network.en.svg)

### Export a profile on the server and import it on the client

1. **Server** — Open **VPN settings → VPN setup wizard**. Choose a mode, listeners, subnet, shared key, and certificate. The certificate must cover the DNS name or IP clients will use. For a trial, the wizard can generate a temporary test certificate. Save, apply, and start the VPN.
2. Under **VPN accounts**, create a separate account for each device and select **Export client profile**. Enter a reachable endpoint such as `quic://vpn.example.com:8444/vpn`. Choose the network and P2P settings. Download the `.sgate` file and retain the import code. **Deliver them through separate secure channels.**
3. **Client** — Open **VPN settings → VPN servers → Import client profile**. Select the file and enter the code. Importing adds a profile without switching the active connection. Test the profile, switch to it, and start the VPN. Alternatively, preview the import in step two of the wizard or enter the settings manually.
4. The client overview shows the virtual IP and separate charts for total, proxy, VPN, and P2P traffic. On the server, check the account and connection time under **Online clients**. Use **Diagnostics** to inspect the path, protocol, latency, and packet loss for a destination VPN IP.

The client stores separate addresses, subnets, credentials, and certificate trust settings for multiple servers. One profile is active at a time. Imported profiles use strict verification and pin the server certificate by default. When the certificate changes, verify the new fingerprint or import an updated profile. Server administrators can search and disable accounts, restrict relay use, and disconnect individual clients.

### Direct connections, TURN, and server relay

| Path | When to use it |
| --- | --- |
| VPN server relay | P2P was skipped, or a direct path failed and policy permits relay |
| Direct P2P | The server allows peer access, clients prefer direct connections, and ICE finds a usable path |
| TURN relay | A direct NAT traversal attempt fails and a configured TURN service is available |

Start with the advanced STUN/TURN settings blank in most deployments. STUN helps discover public address mappings. TURN provides a relay. Built-in TURN is off by default. A TURN-only policy requires reachable TURN endpoints and credentials. If the server is behind NAT, set `vpn-peer-advertise` to advertise the external discovery address and port. [VPN guide](docs/vpn.md) and [relay comparison](docs/vpn-relay-comparison.md) (Chinese).

<a id="mesh"></a>
## Server mesh across sites

Each site can connect clients to a nearby server. All nodes share one overall VPN network, such as `10.77.0.0/16`, and each owns a distinct subnet. Solid lines show direct links. The dotted line represents an optional redundant link.

```mermaid
flowchart LR
    A["A · Engineering<br/>10.77.1.0/24"] --- B["B · Relay<br/>10.77.2.0/24"]
    B --- C["C · Relay<br/>10.77.3.0/24"]
    C --- D["D · Cloud apps<br/>10.77.4.0/24"]
    A -.- C
```

1. **Assign identities and addresses.** Use **Certificate management** to issue a separate certificate for each node under the same mesh CA. The DNS SAN must match the node ID. Import the trusted CA, node certificate, and node key on each host. Set its subnet and VPN IP, for example `10.77.3.1` on C.
2. **Connect two nodes.** Suppose C initiates a connection to B. On B, allow inbound access for C's node ID and actual public source IPv4 address, then issue a dedicated key. On C, create an outbound connection with B's ID, endpoint, and the key B issued to C. Save and apply. One established connection carries traffic in both directions. If both nodes initiate connections, each must issue its own inbound key.
3. **Authorize relays.** Enable relaying on B and C and grant relay permission on the relevant links. Without the A–C shortcut, D can reach A through C and B. The forwarding nodes need explicit authorization.
4. **Check the route.** The overview topology shows the selected path and the transport on each hop. When authorized alternatives exist, routing can adapt to link quality and reroute around failures. With a single path, a broken intermediate link disconnects downstream sites.

Routing takes round-trip time and send queue pressure into account on each hop. For QUIC links it also considers transport loss estimates and available bandwidth estimates. Repeated samples confirm changes in link quality to avoid frequent route changes. A failed link can be withdrawn without waiting for this confirmation.

Mesh certificates authenticate nodes to each other. VPN clients separately verify the VPN server certificate. Replace the locally generated test credentials in production and keep the CA signing key on the issuing host. [Mesh configuration and authentication in Chinese](docs/vpn-mesh.md)

## Ports and troubleshooting

These are common template and wizard values. Check the active configuration and expose only the listeners you use.

| Purpose | UDP | TCP |
| --- | --- | --- |
| Client VPN access | 8444 QUIC, optional 8445 DTLS | Optional 8444 TLS/TCP and WSS |
| P2P discovery and registration | 8446 | — |
| Server mesh | 8447 QUIC, optional 8448 DTLS | Optional 8447 TLS/TCP and WSS |
| Built-in TURN (optional) | 8449 | 8449 TCP, 8450 TLS |

TURN also needs a reachable public IP and an open relay port range. Bind QUIC and native UDP/DTLS to separate UDP ports.

- **No local proxy listener** — Check the client mappings, bind address, and logs. If the connection fails, test the backend from the server and check the target allowlist.
- **Certificate verification failed** — Check the destination against the certificate SAN, then verify the CA or fingerprint. Pinning still requires an address match.
- **Ping works but the service does not** — Check the application bind address, destination port, and host firewall. Linux server nodes can restrict access to local services by source node and port.
- **Unstable throughput** — Check for a relay detour in the topology and compare loss, queueing, and transport choice. QUIC and TCP performance depends on the network path.

## Installation keys and upgrades

Release archives exclude private keys, shared secrets and CA signing keys. Unix installers use Bash and OpenSSL to generate local test identities. Windows Setup and portable `install.cmd` generate a local shared key. Separate installations do not automatically trust one another. Import a client profile or provision matching credentials securely. Upgrades preserve existing keys, so rotate any keys previously shipped in older packages. [Packaging checks](docs/secret-checks.md)

## Build and documentation

Use Go 1.24 or later and Make. To build from source, run the following commands.

```sh
git clone https://github.com/fly-speed/sgate.git
cd sgate
make build
make test
```

To package the current source for Ubuntu x64, run `./package/package-release.sh ubuntu amd64` and use the matching checksum generated in `dist/`.

The first Make build or test uses Bash and OpenSSL to generate local test certificates and keys. Run `make test-identities` before direct Go tests. Separate checkouts have independent test identities. Replace local test credentials before production use.

`make build` writes `sgate-client`, `sgate-server`, and the standalone `sgate-vpn` tool to `bin/`. The client and server already include VPN functionality. Race tests require a C compiler. Use `sudo make install` to install the built binaries.

- [Deployment and configuration reference](docs/reference.en.md) · [Configuration examples](samples/README.md) · [Architecture in Chinese](docs/architecture.md)
- [UDP/DTLS VPN](docs/vpn-udp.md) · [QUIC monitoring and performance](docs/quic-performance.md) (Chinese)
- [Unix release script](package/package-release.sh) · [Windows installer build](package/build-windows-installer.bat) · [License](LICENSE)

## Contributing

[Pull requests](https://github.com/fly-speed/sgate/pulls) are welcome. When [reporting a bug](https://github.com/fly-speed/sgate/issues), include your OS, version, steps to reproduce and redacted logs. Keep shared secrets, private keys, account files and client profiles out of public reports.
