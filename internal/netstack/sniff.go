package netstack

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
)

// SniffDomain extracts the target hostname from a TLS ClientHello (SNI) or plain HTTP Host header.
// Returns ("", false) if the payload does not contain a recognizable hostname.
func SniffDomain(data []byte) (string, bool) {
	if host, ok := sniffTLSSNI(data); ok {
		return host, true
	}
	if host, ok := sniffHTTPHost(data); ok {
		return host, true
	}
	return "", false
}

// sniffTLSSNI parses an RFC 6066 server_name extension from a TLS ClientHello record.
func sniffTLSSNI(data []byte) (string, bool) {
	// TLS record header (5 bytes) + Handshake header (4 bytes) + ClientHello version/random (34 bytes)
	if len(data) < 43 {
		return "", false
	}
	// ContentType = Handshake (22), LegacyRecordVersion = 0x03xx
	if data[0] != 0x16 || data[1] != 0x03 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(data) {
		// ClientHello may be split across TCP segments; parse what we have up to len(data).
		recEnd = len(data)
	}
	// HandshakeType = ClientHello (1)
	if data[5] != 0x01 {
		return "", false
	}

	pos := 9 // start of ClientHello body
	// ClientVersion (2) + Random (32)
	pos += 2 + 32
	if pos >= recEnd {
		return "", false
	}

	// SessionID
	sessionIDLen := int(data[pos])
	pos += 1 + sessionIDLen
	if pos+2 > recEnd {
		return "", false
	}

	// CipherSuites
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > recEnd {
		return "", false
	}

	// CompressionMethods
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > recEnd {
		return "", false
	}

	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > recEnd {
		extEnd = recEnd
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return "", false
		}
		if extType == 0x0000 { // server_name
			return parseSNIExtension(data[pos : pos+extLen])
		}
		pos += extLen
	}
	return "", false
}

func parseSNIExtension(ext []byte) (string, bool) {
	if len(ext) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	pos := 2
	end := 2 + listLen
	if end > len(ext) {
		end = len(ext)
	}
	for pos+3 <= end {
		nameType := ext[pos]
		nameLen := int(binary.BigEndian.Uint16(ext[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", false
		}
		if nameType == 0x00 { // host_name
			host := normalizeHost(string(ext[pos : pos+nameLen]))
			if host != "" {
				return host, true
			}
		}
		pos += nameLen
	}
	return "", false
}

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
}

func sniffHTTPHost(data []byte) (string, bool) {
	matchedMethod := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(data, m) {
			matchedMethod = true
			break
		}
	}
	if !matchedMethod {
		return "", false
	}

	headerBlock := data
	if idx := bytes.Index(data, []byte("\r\n\r\n")); idx >= 0 {
		headerBlock = data[:idx]
	}

	lines := bytes.Split(headerBlock, []byte("\r\n"))
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(line[:colon])), "Host") {
			rawHost := strings.TrimSpace(string(line[colon+1:]))
			if h, _, err := net.SplitHostPort(rawHost); err == nil {
				rawHost = h
			}
			host := normalizeHost(rawHost)
			if host != "" {
				return host, true
			}
		}
	}
	return "", false
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.TrimSuffix(h, "."))
	h = strings.ToLower(h)
	if h == "" || len(h) > 255 {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return h
}
