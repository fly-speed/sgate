package vpn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/sys/unix"
)

func ccCPU() float64 {
	var r unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_SELF, &r)
	return float64(r.Utime.Nano()+r.Stime.Nano()) / 1e9
}

// Test-only, mutually authenticated, time-bounded transport benchmark.
// The listener measures delivery. Dialer writes bulk and echoes tiny probes.
func TestMeshCCLab(t *testing.T) {
	role := os.Getenv("SG_CC_ROLE")
	if role == "" {
		t.Skip("explicit lab only")
	}
	listen := role == "rx"
	mode := os.Getenv("SG_CC_MODE")
	addr := os.Getenv("SG_CC_ADDR")
	seconds, _ := strconv.Atoi(os.Getenv("SG_CC_TIME"))
	if seconds < 2 || seconds > 60 {
		t.Fatal("duration")
	}
	duration := time.Duration(seconds) * time.Second
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	cert, err := tls.LoadX509KeyPair("lab.pem", "lab.key")
	check(err)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	check(err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, ServerName: "sgate-lab.invalid", RootCAs: roots, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, NextProtos: []string{"sgate-test-cc"}}
	ctx, cancel := context.WithTimeout(context.Background(), duration+22*time.Second)
	defer cancel()
	var streams [2]io.ReadWriter
	var tcp *net.TCPConn
	var metrics *meshQUICMetrics
	if mode == "tcp" {
		var ln net.Listener
		if listen {
			ln, err = net.Listen("tcp4", addr)
			check(err)
			defer ln.Close()
		}
		for i := range streams {
			var c net.Conn
			if listen {
				c, err = ln.Accept()
			} else {
				c, err = net.DialTimeout("tcp4", addr, 8*time.Second)
			}
			check(err)
			defer c.Close()
			check(c.SetDeadline(time.Now().Add(duration + 18*time.Second)))
			var st *tls.Conn
			if listen {
				st = tls.Server(c, cfg)
			} else {
				raw := c.(*net.TCPConn)
				fd, e := raw.SyscallConn()
				check(e)
				check(fd.Control(func(f uintptr) { err = unix.SetsockoptString(int(f), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr") }))
				check(err)
				if i == 0 {
					tcp = raw
				}
				st = tls.Client(c, cfg)
			}
			check(st.HandshakeContext(ctx))
			streams[i] = st
		}
	} else {
		if mode != "bbr" && mode != "cubic" {
			t.Fatal(mode)
		}
		t.Setenv("SGATE_MESH_QUIC_CC", mode)
		if val := os.Getenv("SG_CC_THRESHOLD"); val != "" {
			threshold, e := strconv.ParseUint(val, 10, 64)
			check(e)
			if threshold < 3 || threshold > 64 {
				t.Fatal("threshold")
			}
			t.Setenv("SGATE_MESH_QUIC_BBR_REORDER", val)
		}
		q := meshQUICConfig()
		var c *quic.Conn
		if listen && os.Getenv("SG_CC_MESH_SOCKET") == "1" {
			u, e := net.ResolveUDPAddr("udp4", addr)
			check(e)
			sock, e := net.ListenUDP("udp4", u)
			check(e)
			defer sock.Close()
			ln, e := quic.Listen(meshFastSocket(sock), cfg, q)
			check(e)
			defer ln.Close()
			c, err = ln.Accept(ctx)
		} else if listen {
			ln, e := quic.ListenAddr(addr, cfg, q)
			check(e)
			defer ln.Close()
			c, err = ln.Accept(ctx)
		} else if os.Getenv("SG_CC_MESH_SOCKET") == "1" {
			c, metrics, err = dialMeshQUIC(ctx, addr, cfg)
		} else {
			c, err = quic.DialAddr(ctx, addr, cfg, q)
		}
		check(err)
		defer c.CloseWithError(0, "end")
		if metrics == nil {
			metrics = takeMeshQUICMetrics(c)
		}
		if metrics == nil || metrics.snapshot().CongestionControl != mode {
			t.Fatal("controller mismatch")
		}
		for i := range streams {
			if listen {
				streams[i], err = c.AcceptStream(ctx)
				check(err)
				_, err = io.ReadFull(streams[i], make([]byte, 1))
			} else {
				streams[i], err = c.OpenStreamSync(ctx)
				check(err)
				_, err = streams[i].Write([]byte{1})
			}
			check(err)
		}
	}
	bulk, echo := streams[0], streams[1]
	if !listen {
		_, err = io.ReadFull(echo, make([]byte, 1))
		check(err)
		cpu := ccCPU()
		go func() {
			var buf [32]byte
			for {
				if _, e := io.ReadFull(echo, buf[:]); e != nil {
					return
				}
				if _, e := echo.Write(buf[:]); e != nil {
					return
				}
			}
		}()
		go func() {
			buf := make([]byte, 32768)
			for {
				if _, e := bulk.Write(buf); e != nil {
					return
				}
			}
		}()
		if os.Getenv("SG_CC_DETAIL") == "1" {
			start := time.Now()
			for j := 1; j <= seconds*2; j++ {
				time.Sleep(time.Until(start.Add(time.Duration(j) * 500 * time.Millisecond)))
				if tcp != nil {
					fd, e := tcp.SyscallConn()
					check(e)
					check(fd.Control(func(f uintptr) {
						v, e := unix.GetsockoptTCPInfo(int(f), unix.IPPROTO_TCP, unix.TCP_INFO)
						err = e
						if e == nil {
							fmt.Printf("MODEL %d %d %d %d %d\n", j, v.Snd_cwnd*v.Snd_mss, v.Unacked*v.Snd_mss, v.Rtt, v.Total_retrans)
						}
					}))
					check(err)
				} else {
					fmt.Printf("MODEL %d %d %d %d %d\n", j, metrics.cwnd.Load(), metrics.inflight.Load(), metrics.rtt.Load(), metrics.lost.Load())
				}
			}
		} else {
			time.Sleep(duration)
		}
		var sent, lost uint64
		if tcp != nil {
			fd, e := tcp.SyscallConn()
			check(e)
			check(fd.Control(func(f uintptr) {
				var v *unix.TCPInfo
				v, err = unix.GetsockoptTCPInfo(int(f), unix.IPPROTO_TCP, unix.TCP_INFO)
				if err == nil {
					sent = uint64(v.Data_segs_out)
					lost = uint64(v.Total_retrans)
				}
			}))
			check(err)
		} else {
			sent = metrics.sent.Load()
			lost = metrics.lost.Load()
			fmt.Printf("LOSS reorder=%d time=%d pto=%d blocked=%d\n", metrics.reorderLoss.Load(), metrics.timeLoss.Load(), metrics.pto.Load(), metrics.flowBlocked.Load())
		}
		fmt.Printf("TX %s cpu=%.3f sent=%d loss=%d\n", mode, 100*(ccCPU()-cpu)/duration.Seconds(), sent, lost)
		time.Sleep(2 * time.Second)
		return
	}
	var n atomic.Int64
	go func() {
		b := make([]byte, 32768)
		for {
			m, e := bulk.Read(b)
			n.Add(int64(m))
			if e != nil {
				return
			}
		}
	}()
	cpu := ccCPU()
	start := time.Now()
	_, err = echo.Write([]byte{1})
	check(err)
	samples := make(chan int64, seconds*60)
	go func() {
		var b [32]byte
		for {
			if _, e := io.ReadFull(echo, b[:]); e != nil {
				return
			}
			samples <- time.Since(start).Microseconds() - int64(binary.BigEndian.Uint64(b[:]))
		}
	}()
	if os.Getenv("SG_CC_DETAIL") == "1" {
		fmt.Println("START", start.UnixMilli())
		go func() {
			for j := 1; j < seconds*2; j++ {
				time.Sleep(time.Until(start.Add(time.Duration(j) * 500 * time.Millisecond)))
				fmt.Printf("READ %d %d\n", j, n.Load())
			}
		}()
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	stop := time.NewTimer(duration)
	defer stop.Stop()
	var sent atomic.Int64
	go func() {
		var b [32]byte
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if time.Since(start) >= duration-2*time.Second {
					return
				}
				binary.BigEndian.PutUint64(b[:], uint64(time.Since(start).Microseconds()))
				if _, e := echo.Write(b[:]); e != nil {
					return
				}
				sent.Add(1)
			}
		}
	}()
	<-stop.C
	count, used, expected := n.Load(), ccCPU()-cpu, sent.Load()
	var v []int64
	for len(samples) > 0 {
		v = append(v, <-samples)
	}
	slices.Sort(v)
	if count == 0 || len(v) == 0 {
		t.Fatal("no data")
	}
	fmt.Printf("RX %s cpu=%.3f bytes=%d kib=%.1f replies=%d probes=%d p99ms=%.2f\n", mode, 100*used/duration.Seconds(), count, float64(count)/1024/duration.Seconds(), len(v), expected, float64(v[(len(v)*99-1)/100])/1000)
	time.Sleep(time.Second)
}
