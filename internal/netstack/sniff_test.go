package netstack

import (
	"encoding/binary"
	"testing"
)

func buildTestClientHello(serverName string) []byte {
	// Build server_name extension
	nameBytes := []byte(serverName)
	sniExtData := make([]byte, 2+1+2+len(nameBytes))
	binary.BigEndian.PutUint16(sniExtData[0:2], uint16(1+2+len(nameBytes)))
	sniExtData[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniExtData[3:5], uint16(len(nameBytes)))
	copy(sniExtData[5:], nameBytes)

	exts := make([]byte, 4+len(sniExtData))
	binary.BigEndian.PutUint16(exts[0:2], 0x0000) // server_name
	binary.BigEndian.PutUint16(exts[2:4], uint16(len(sniExtData)))
	copy(exts[4:], sniExtData)

	// ClientHello body
	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03)              // TLS 1.2
	body = append(body, make([]byte, 32)...)     // Random
	body = append(body, 0x00)                    // SessionID len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // CipherSuites len=2, TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)              // Compression len=1, null
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	body = append(body, extLen...)
	body = append(body, exts...)

	// Handshake header
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record header
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestSniffDomainTLSAndHTTP(t *testing.T) {
	ch := buildTestClientHello("www.Google.com")
	host, ok := SniffDomain(ch)
	if !ok || host != "www.google.com" {
		t.Fatalf("SniffDomain(TLS) = (%q, %v), want (www.google.com, true)", host, ok)
	}

	httpReq := []byte("GET / HTTP/1.1\r\nHost: API.Example.com:8080\r\nUser-Agent: test\r\n\r\n")
	host, ok = SniffDomain(httpReq)
	if !ok || host != "api.example.com" {
		t.Fatalf("SniffDomain(HTTP) = (%q, %v), want (api.example.com, true)", host, ok)
	}

	if h, ok := SniffDomain([]byte("random binary payload")); ok {
		t.Fatalf("expected false on non-TLS/HTTP payload, got %q", h)
	}
}
