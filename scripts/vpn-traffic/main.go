package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

func main() {
	listen := flag.String("listen", "", "test-only overlay TCP listener")
	target := flag.String("target", "", "overlay peer IP")
	source := flag.String("source", "", "optional local IP for a physical baseline")
	size := flag.Int64("bytes", 1048576, "bytes in each direction")
	out := flag.String("out", "", "JSON result file")
	flag.Parse()
	buf := make([]byte, 65536)
	for i := range buf {
		buf[i] = byte(i % 251)
	}
	write := func(c net.Conn, n int64) error {
		for n > 0 {
			k := int64(len(buf))
			if n < k {
				k = n
			}
			if _, e := c.Write(buf[:k]); e != nil {
				return e
			}
			n -= k
		}
		return nil
	}
	if *listen != "" {
		l, e := net.Listen("tcp", *listen)
		if e != nil {
			log.Fatal(e)
		}
		log.Print("test listener ready ", l.Addr())
		for {
			c, e := l.Accept()
			if e != nil {
				log.Fatal(e)
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Minute))
				var n uint64
				if binary.Read(c, binary.BigEndian, &n) != nil || n > 64<<20 {
					return
				}
				h := sha256.New()
				if _, e := io.CopyN(h, c, int64(n)); e != nil {
					return
				}
				if _, e := c.Write(h.Sum(nil)); e != nil {
					return
				}
				write(c, int64(n))
			}()
		}
	}
	addr := *target
	if _, _, e := net.SplitHostPort(addr); e != nil {
		addr = net.JoinHostPort(addr, "29101")
	}
	if *size < 1 || *size > 64<<20 {
		log.Fatal("invalid byte limit")
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if *source != "" {
		ip := net.ParseIP(*source)
		if ip == nil {
			log.Fatal("invalid source IP")
		}
		dialer.LocalAddr = &net.TCPAddr{IP: ip}
	}
	c, e := dialer.Dial("tcp", addr)
	if e != nil {
		log.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	if e = binary.Write(c, binary.BigEndian, uint64(*size)); e != nil {
		log.Fatal(e)
	}
	h := sha256.New()
	left := *size
	for left > 0 {
		k := int64(len(buf))
		if left < k {
			k = left
		}
		h.Write(buf[:k])
		left -= k
	}
	expected := hex.EncodeToString(h.Sum(nil))
	began := time.Now()
	if e = write(c, *size); e != nil {
		log.Fatal(e)
	}
	digest := make([]byte, 32)
	if _, e = io.ReadFull(c, digest); e != nil {
		log.Fatal(e)
	}
	upload := time.Since(began).Seconds()
	if hex.EncodeToString(digest) != expected {
		log.Fatal("upload corrupted")
	}
	began = time.Now()
	h.Reset()
	if _, e = io.CopyN(h, c, *size); e != nil {
		log.Fatal(e)
	}
	download := time.Since(began).Seconds()
	if hex.EncodeToString(h.Sum(nil)) != expected {
		log.Fatal("download corrupted")
	}
	r := map[string]any{"target": addr, "local_endpoint": c.LocalAddr().String(), "remote_endpoint": c.RemoteAddr().String(), "bytes_each_direction": *size, "sha256": expected, "verified_both_directions": true, "upload_seconds": upload, "download_seconds": download, "upload_mbps": float64(*size) * 8 / upload / 1e6, "download_mbps": float64(*size) * 8 / download / 1e6, "finished_utc": time.Now().UTC().Format(time.RFC3339)}
	b, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(b))
	if *out != "" {
		if e = os.WriteFile(*out, b, 0600); e != nil {
			log.Fatal(e)
		}
	}
}
