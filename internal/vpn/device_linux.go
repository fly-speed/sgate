//go:build linux

package vpn

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
	wgtun "sgate/third_party/wgtun"
)

func OpenTUN(name string) (*TUN, error)     { return openNamedTUN(name, false) }
func OpenMeshTUN(name string) (*TUN, error) { return openNamedTUN(name, true) }
func openNamedTUN(name string, mesh bool) (*TUN, error) {
	if name == "" {
		name = "sgate0"
	}
	if _, err := net.InterfaceByName(name); err == nil {
		return nil, fmt.Errorf("interface %s already exists; refusing to modify it", name)
	}
	// Offload changes only local TUN I/O. The peer still receives normal,
	// checksummed IP packets, so no wire-protocol negotiation is needed.
	if dev, err := openLinuxTUN(name, true, mesh); err == nil {
		return dev, nil
	}
	if mesh {
		return openNamedTUN(name, false)
	}
	return openLinuxTUN(name, false, false)
}
func openLinuxTUN(name string, offload, mesh bool) (*TUN, error) {
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if offload {
		flags |= unix.IFF_VNET_HDR
	}
	req.SetUint16(flags)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		unix.Close(fd)
		return nil, err
	}
	var file *os.File
	if mesh {
		file = os.NewFile(uintptr(fd), "sgate-mesh-tun")
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		if file != nil {
			file.Close()
		} else {
			unix.Close(fd)
		}
		return nil, err
	}
	if file == nil {
		file = os.NewFile(uintptr(fd), "sgate-tun")
	}
	if offload {
		native, err := wgtun.CreateTUNFromFile(file, 1280)
		if err != nil {
			file.Close()
			return nil, err
		}
		// The app owns link setup and recovery; consume status notifications
		// so the library's monitored backend never blocks on its event queue.
		go func() {
			for range native.Events() {
			}
		}()
		backend := newLinuxGSOTUN(native)
		if mesh {
			t := native.(*wgtun.NativeTun)
			if err = t.EnableMeshCadence(); err != nil {
				native.Close()
				return nil, err
			}
			backend.shortWriter.waitWrite = t.WaitWrite
			backend.writeFrame = t.WriteFrame
		}
		backend.shortWriter.nonblock = true // SetNonblock above, fd owned for life of TUN.
		return &TUN{name: req.Name(), backend: backend}, nil
	}
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &TUN{file: file, raw: raw, name: req.Name()}, nil
}

// ReadPackets uses offload bursts when supported. The plain-TUN fallback
// blocks for the first packet only, then drains currently readable packets.
// RawConn preserves Go's poller/close semantics without an artificial delay.
func (d *TUN) ReadPackets(packets [][]byte) (int, error) {
	if len(packets) == 0 {
		return 0, io.ErrShortBuffer
	}
	for _, p := range packets {
		if len(p) == 0 {
			return 0, io.ErrShortBuffer
		}
	}
	if batch, ok := d.backend.(packetBatchDevice); ok {
		return batch.ReadPackets(packets)
	}
	if d.raw == nil {
		n, err := d.Read(packets[0])
		if n == 0 {
			return 0, err
		}
		packets[0] = packets[0][:n]
		return 1, err
	}
	count := 0
	var readErr error
	err := d.raw.Read(func(fd uintptr) bool {
		for count < len(packets) {
			n, err := unix.Read(int(fd), packets[count])
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return count > 0
			}
			if err != nil {
				readErr = err
				return true
			}
			if n == 0 {
				readErr = io.EOF
				return true
			}
			packets[count] = packets[count][:n]
			count++
		}
		return true
	})
	if err != nil {
		return count, err
	}
	return count, readErr
}

func (d *TUN) meshReadBatched(now time.Time) bool {
	if backend, ok := d.backend.(*linuxGSOTUN); ok {
		if dev, ok := backend.native.(*wgtun.NativeTun); ok {
			return dev.MeshReadBatched(now)
		}
	}
	return false
}

func (d *TUN) meshBatchHint(now time.Time, local bool) {
	if backend, ok := d.backend.(*linuxGSOTUN); ok {
		if dev, ok := backend.native.(*wgtun.NativeTun); ok {
			dev.MeshBatchHint(now, local)
		}
	}
}

func (d *TUN) meshRelayHint(now time.Time) {
	if backend, ok := d.backend.(*linuxGSOTUN); ok {
		if dev, ok := backend.native.(*wgtun.NativeTun); ok {
			dev.MeshRelayHint(now)
		}
	}
}
