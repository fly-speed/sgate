Linux TUN subset of golang.zx2c4.com/wireguard/tun at
v0.0.0-20250521234502-f333402bd9cb (MIT, see LICENSE).

Only the Linux sgate TUN adapter imports this copy. The local change in
tun_linux.go and read_linux.go uses Go's poller for waiting and a nonblocking
read syscall for the packet. Device events, virtio headers and GSO/GRO are
handled by the upstream implementation. Keep the source and license in sync
when updating the module.
