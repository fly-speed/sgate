//go:build !linux

package quic

func newInlineWriter(sendConn) inlineWrite { return nil }
