package dns

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync/atomic"
)

const (
	TypeA     uint16 = 1
	TypeAAAA  uint16 = 28
	TypeSVCB  uint16 = 64
	TypeHTTPS uint16 = 65

	ClassIN uint16 = 1

	rcodeNoError  = 0
	rcodeServFail = 2
)

// Question represents the parsed first question from a DNS query packet.
type Question struct {
	ID          uint16
	RD          bool
	Name        string // normalized lowercase without trailing dot
	QType       uint16
	QClass      uint16
	QuestionEnd int // byte offset right after QCLASS in the original query
}

// ParseQuery parses the DNS header and first question section (RFC 1035).
func ParseQuery(msg []byte) (Question, error) {
	if len(msg) < 12 {
		return Question{}, fmt.Errorf("dns: 报文过短 (%d bytes)", len(msg))
	}
	if msg[2]&0x80 != 0 {
		return Question{}, fmt.Errorf("dns: 不是查询报文 (QR=1)")
	}
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return Question{}, fmt.Errorf("dns: QDCOUNT 为 0")
	}

	name, off, err := parseQName(msg, 12)
	if err != nil {
		return Question{}, err
	}
	if off+4 > len(msg) {
		return Question{}, fmt.Errorf("dns: 缺少 QTYPE/QCLASS")
	}

	return Question{
		ID:          binary.BigEndian.Uint16(msg[0:2]),
		RD:          msg[2]&0x01 != 0,
		Name:        strings.ToLower(name),
		QType:       binary.BigEndian.Uint16(msg[off : off+2]),
		QClass:      binary.BigEndian.Uint16(msg[off+2 : off+4]),
		QuestionEnd: off + 4,
	}, nil
}

func parseQName(msg []byte, offset int) (string, int, error) {
	var labels []string
	cur := offset
	endOff := -1
	jumped := false
	steps := 0

	for {
		if steps++; steps > 128 {
			return "", 0, fmt.Errorf("dns: 域名压缩指针循环")
		}
		if cur >= len(msg) {
			return "", 0, fmt.Errorf("dns: 域名越界")
		}
		length := int(msg[cur])
		if length == 0 {
			if !jumped {
				endOff = cur + 1
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return "", 0, fmt.Errorf("dns: 压缩指针截断")
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3fff)
			if !jumped {
				endOff = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		if length&0xc0 != 0 {
			return "", 0, fmt.Errorf("dns: 非法域名标签长度 0x%02x", length)
		}
		cur++
		if cur+length > len(msg) {
			return "", 0, fmt.Errorf("dns: 域名标签内容截断")
		}
		labels = append(labels, string(msg[cur:cur+length]))
		cur += length
	}

	if endOff < 0 {
		return "", 0, fmt.Errorf("dns: 无法确定域名结束偏移")
	}
	return strings.Join(labels, "."), endOff, nil
}

// BuildAResponse synthesizes an RFC 1035 A-record response with the given IPv4 address and TTL.
func BuildAResponse(query []byte, q Question, ip [4]byte, ttl uint32) []byte {
	qBytes := query[12:q.QuestionEnd]
	resp := make([]byte, 12+len(qBytes)+16)

	writeRespHeader(resp, q, 1, rcodeNoError)
	copy(resp[12:], qBytes)

	ans := resp[12+len(qBytes):]
	ans[0] = 0xc0 // compression pointer to QNAME at offset 12
	ans[1] = 0x0c
	binary.BigEndian.PutUint16(ans[2:4], TypeA)
	binary.BigEndian.PutUint16(ans[4:6], ClassIN)
	binary.BigEndian.PutUint32(ans[6:10], ttl)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], ip[:])

	return resp
}

// BuildNODATAResponse synthesizes an empty NOERROR response (used for AAAA / HTTPS queries).
func BuildNODATAResponse(query []byte, q Question) []byte {
	qBytes := query[12:q.QuestionEnd]
	resp := make([]byte, 12+len(qBytes))
	writeRespHeader(resp, q, 0, rcodeNoError)
	copy(resp[12:], qBytes)
	return resp
}

// BuildServFailResponse synthesizes a SERVFAIL response when fallback resolution fails.
func BuildServFailResponse(query []byte, q Question) []byte {
	qBytes := query[12:q.QuestionEnd]
	resp := make([]byte, 12+len(qBytes))
	writeRespHeader(resp, q, 0, rcodeServFail)
	copy(resp[12:], qBytes)
	return resp
}

func writeRespHeader(dst []byte, q Question, anCount uint16, rcode byte) {
	binary.BigEndian.PutUint16(dst[0:2], q.ID)
	flagsHi := byte(0x80) // QR=1, Opcode=0, AA=0, TC=0
	if q.RD {
		flagsHi |= 0x01
	}
	flagsLo := byte(0x80) | (rcode & 0x0f) // RA=1, Z=0, RCODE
	dst[2] = flagsHi
	dst[3] = flagsLo
	binary.BigEndian.PutUint16(dst[4:6], 1)       // QDCOUNT
	binary.BigEndian.PutUint16(dst[6:8], anCount) // ANCOUNT
	binary.BigEndian.PutUint16(dst[8:10], 0)      // NSCOUNT
	binary.BigEndian.PutUint16(dst[10:12], 0)     // ARCOUNT
}

var ipIDCounter atomic.Uint32

// BuildIPv4UDPPacket assembles a raw IPv4 + UDP packet with zeroed checksums
// ready for WinDivertHelperCalcChecksums + WinDivertSend.
func BuildIPv4UDPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) ([]byte, error) {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	if totalLen > 65535 {
		return nil, fmt.Errorf("dns: UDP 响应过大 (%d bytes)", totalLen)
	}

	pkt := make([]byte, totalLen)
	// IPv4 header (20 bytes)
	pkt[0] = 0x45 // Version=4, IHL=5
	pkt[1] = 0x00 // DSCP/ECN
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(ipIDCounter.Add(1)))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // Don't Fragment
	pkt[8] = 64                                  // TTL
	pkt[9] = 17                                  // Protocol = UDP
	// Checksum [10:12] left 0 for WinDivertHelperCalcChecksums
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])

	// UDP header (8 bytes)
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	// Checksum [26:28] left 0 for WinDivertHelperCalcChecksums
	copy(pkt[28:], payload)

	return pkt, nil
}
