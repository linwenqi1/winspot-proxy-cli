//go:build windows

package windivert

// Layer corresponds to WINDIVERT_LAYER in WinDivert 2.2.
type Layer uint32

const (
	LayerNetwork        Layer = 0
	LayerNetworkForward Layer = 1
	LayerFlow           Layer = 2
	LayerSocket         Layer = 3
	LayerReflect        Layer = 4
)

// Flag corresponds to WINDIVERT_FLAG_* in WinDivert 2.2.
type Flag uint64

const (
	FlagDefault   Flag = 0x0000
	FlagSniff     Flag = 0x0001
	FlagDrop      Flag = 0x0002
	FlagRecvOnly  Flag = 0x0004
	FlagSendOnly  Flag = 0x0008
	FlagNoInstall Flag = 0x0010
	FlagFragments Flag = 0x0020
)

// Param corresponds to WINDIVERT_PARAM in WinDivert 2.2.
type Param uint32

const (
	ParamQueueLen  Param = 0
	ParamQueueTime Param = 1
	ParamQueueSize Param = 2
)

// ShutdownMode corresponds to WINDIVERT_SHUTDOWN in WinDivert 2.2.
type ShutdownMode uint32

const (
	ShutdownRecv ShutdownMode = 0x1
	ShutdownSend ShutdownMode = 0x2
	ShutdownBoth ShutdownMode = 0x3
)

// ChecksumFlag corresponds to WINDIVERT_HELPER_NO_* flags in WinDivertHelperCalcChecksums.
type ChecksumFlag uint64

const (
	ChecksumAll        ChecksumFlag = 0x0000
	ChecksumNoIP       ChecksumFlag = 0x0001
	ChecksumNoICMP     ChecksumFlag = 0x0002
	ChecksumNoICMPv6   ChecksumFlag = 0x0004
	ChecksumNoTCP      ChecksumFlag = 0x0008
	ChecksumNoUDP      ChecksumFlag = 0x0010
	ChecksumNoReplace  ChecksumFlag = 0x0800
)

// Address bitmask constants within Address.Flags (byte offset 10 of WINDIVERT_ADDRESS).
const (
	AddrFlagSniffed     uint8 = 1 << 0
	AddrFlagOutbound    uint8 = 1 << 1
	AddrFlagLoopback    uint8 = 1 << 2
	AddrFlagImpostor    uint8 = 1 << 3
	AddrFlagIPv6        uint8 = 1 << 4
	AddrFlagIPChecksum  uint8 = 1 << 5
	AddrFlagTCPChecksum uint8 = 1 << 6
	AddrFlagUDPChecksum uint8 = 1 << 7
)

// Address matches the exact 80-byte binary layout of WinDivert 2.2 WINDIVERT_ADDRESS on amd64.
//
// C definition (little-endian):
//
//	typedef struct {
//	    INT64  Timestamp;        // offset 0..7
//	    UINT32 Layer:8;          // offset 8
//	    UINT32 Event:8;          // offset 9
//	    UINT32 Sniffed:1;        // offset 10 bit 0
//	    UINT32 Outbound:1;       // offset 10 bit 1
//	    UINT32 Loopback:1;       // offset 10 bit 2
//	    UINT32 Impostor:1;       // offset 10 bit 3
//	    UINT32 IPv6:1;           // offset 10 bit 4
//	    UINT32 IPChecksum:1;     // offset 10 bit 5
//	    UINT32 TCPChecksum:1;    // offset 10 bit 6
//	    UINT32 UDPChecksum:1;    // offset 10 bit 7
//	    UINT32 Reserved1:8;      // offset 11
//	    UINT32 Reserved2;        // offset 12..15
//	    union {
//	        struct { UINT32 IfIdx; UINT32 SubIfIdx; } Network; // offset 16..23
//	        UINT8 Reserved3[64];                               // offset 16..79
//	    };
//	} WINDIVERT_ADDRESS;
type Address struct {
	Timestamp int64
	Layer     uint8
	Event     uint8
	Flags     uint8
	Reserved1 uint8
	Reserved2 uint32
	IfIdx     uint32
	SubIfIdx  uint32
	Reserved3 [56]byte
}

func (a *Address) Sniffed() bool     { return a.Flags&AddrFlagSniffed != 0 }
func (a *Address) Outbound() bool    { return a.Flags&AddrFlagOutbound != 0 }
func (a *Address) Loopback() bool    { return a.Flags&AddrFlagLoopback != 0 }
func (a *Address) Impostor() bool    { return a.Flags&AddrFlagImpostor != 0 }
func (a *Address) IPv6() bool        { return a.Flags&AddrFlagIPv6 != 0 }
func (a *Address) IPChecksum() bool  { return a.Flags&AddrFlagIPChecksum != 0 }
func (a *Address) TCPChecksum() bool { return a.Flags&AddrFlagTCPChecksum != 0 }
func (a *Address) UDPChecksum() bool { return a.Flags&AddrFlagUDPChecksum != 0 }

// SetOutbound sets the packet direction bit (false = INBOUND, true = OUTBOUND).
func (a *Address) SetOutbound(outbound bool) {
	if outbound {
		a.Flags |= AddrFlagOutbound
	} else {
		a.Flags &^= AddrFlagOutbound
	}
}
