package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestClientDialIPSuccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer ln.Close()

	gotTarget := make(chan string, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		// Read greeting
		var g [3]byte
		if _, err := io.ReadFull(conn, g[:]); err != nil {
			return
		}
		if g != [3]byte{0x05, 0x01, 0x00} {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})

		// Read CONNECT request for IPv4
		var req [10]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil {
			return
		}
		ip := net.IP(req[4:8]).String()
		port := binary.BigEndian.Uint16(req[8:10])
		gotTarget <- net.JoinHostPort(ip, string(rune(0))) // keep port check separately
		_ = port

		if req[0] != 0x05 || req[1] != 0x01 || req[3] != 0x01 || ip != "223.5.5.5" || port != 80 {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}

		// Reply success with IPv4 bind address
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90})

		// Echo payload
		_, _ = io.Copy(conn, conn)
	}()

	client := NewClient(ln.Addr().String())
	client.ConnectTimeout = 2 * time.Second

	conn, err := client.DialIP(context.Background(), netip.MustParseAddr("223.5.5.5"), 80)
	if err != nil {
		t.Fatalf("DialIP() unexpected error: %v", err)
	}
	defer conn.Close()

	<-gotTarget

	msg := []byte("hello transparent proxy")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("ReadFull() error: %v", err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("echo mismatch: got %q want %q", reply, msg)
	}
}

func TestClientDialIPRejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		var g [3]byte
		_, _ = io.ReadFull(conn, g[:])
		_, _ = conn.Write([]byte{0x05, 0x00})
		var req [10]byte
		_, _ = io.ReadFull(conn, req[:])
		// Connection refused (0x05)
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}()

	client := NewClient(ln.Addr().String())
	_, err = client.DialIP(context.Background(), netip.MustParseAddr("1.1.1.1"), 443)
	if err == nil {
		t.Fatalf("expected error on rejected SOCKS5 CONNECT, got nil")
	}
}

func TestClientDialDomainSuccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer ln.Close()

	gotDomain := make(chan string, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		var g [3]byte
		if _, err := io.ReadFull(conn, g[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})

		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		if hdr[0] != 0x05 || hdr[1] != 0x01 || hdr[3] != 0x03 {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		dlen := int(hdr[4])
		rest := make([]byte, dlen+2)
		if _, err := io.ReadFull(conn, rest); err != nil {
			return
		}
		domain := string(rest[:dlen])
		port := binary.BigEndian.Uint16(rest[dlen : dlen+2])
		if domain != "www.google.com" || port != 443 {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		gotDomain <- domain

		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1e, 0xd9})
		_, _ = io.Copy(conn, conn)
	}()

	client := NewClient(ln.Addr().String())
	conn, err := client.DialDomain(context.Background(), "www.google.com.", 443)
	if err != nil {
		t.Fatalf("DialDomain() unexpected error: %v", err)
	}
	defer conn.Close()

	if d := <-gotDomain; d != "www.google.com" {
		t.Fatalf("got domain %q, want www.google.com", d)
	}

	msg := []byte("socks5h ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("ReadFull() error: %v", err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("echo mismatch: got %q want %q", reply, msg)
	}
}
