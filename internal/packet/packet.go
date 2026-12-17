// Package packet turns captured frames into the TCP segments hivemoth
// reads: addresses, ports, sequence numbers, flags, hop limit and payload.
// Anything that is not TCP over IPv4 or IPv6 is reported as ErrNotTCP and
// skipped.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/betulaydurmuss/hivemoth/internal/pcap"
)

// Errors that callers count rather than fail on.
var (
	// ErrNotTCP marks a frame that carries something other than TCP.
	ErrNotTCP = errors.New("not a TCP segment")
	// ErrFragment marks a fragment of an IP datagram. TCP senders do not
	// fragment, so fragments are counted, not reassembled.
	ErrFragment = errors.New("IP fragment")
	// ErrShort marks a frame cut off before the end of the TCP header, or
	// one whose lengths do not add up.
	ErrShort = errors.New("frame too short")
	// ErrLink marks a link type this package does not decode.
	ErrLink = errors.New("unsupported link type")
)

// Flags are the TCP control bits.
type Flags uint8

// TCP flags.
const (
	FIN Flags = 1 << iota
	SYN
	RST
	PSH
	ACK
	URG
	ECE
	CWR
)

// Has reports whether every bit of g is set.
func (f Flags) Has(g Flags) bool { return f&g == g }

func (f Flags) String() string {
	names := []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}
	var parts []string
	for i, n := range names {
		if f&(1<<i) != 0 {
			parts = append(parts, n)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// Packet is a decoded TCP segment.
type Packet struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	// TTL is the IPv4 time to live or the IPv6 hop limit.
	TTL      uint8
	Seq, Ack uint32
	Flags    Flags
	Window   uint16
	// Payload holds the captured part of the TCP payload; Len is the size
	// the IP header implies, which is right even when the capture kept
	// only the first bytes of the frame.
	Payload []byte
	Len     int
}

// Source returns the sending address and port.
func (p Packet) Source() netip.AddrPort { return netip.AddrPortFrom(p.Src, p.SrcPort) }

// Destination returns the receiving address and port.
func (p Packet) Destination() netip.AddrPort { return netip.AddrPortFrom(p.Dst, p.DstPort) }

// Cut reports whether the capture kept less of the payload than was sent.
func (p Packet) Cut() bool { return len(p.Payload) < p.Len }

// Decode reads one frame of the given link type.
func Decode(link pcap.LinkType, b []byte) (Packet, error) {
	var ip []byte
	switch link {
	case pcap.LinkEthernet:
		if len(b) < 14 {
			return Packet{}, ErrShort
		}
		et := binary.BigEndian.Uint16(b[12:14])
		b = b[14:]
		// 802.1Q, 802.1ad and the old QinQ tag type may be stacked.
		for et == 0x8100 || et == 0x88a8 || et == 0x9100 {
			if len(b) < 4 {
				return Packet{}, ErrShort
			}
			et = binary.BigEndian.Uint16(b[2:4])
			b = b[4:]
		}
		if et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b
	case pcap.LinkNull, pcap.LinkLoop:
		// A 4-byte address family in host (null) or network (loop) order;
		// the IP version nibble says the same thing more reliably.
		if len(b) < 4 {
			return Packet{}, ErrShort
		}
		ip = b[4:]
	case pcap.LinkRaw, pcap.LinkIPv4, pcap.LinkIPv6:
		ip = b
	case pcap.LinkLinuxSLL:
		if len(b) < 16 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[14:16]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b[16:]
	case pcap.LinkSLL2:
		if len(b) < 20 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[0:2]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b[20:]
	default:
		return Packet{}, fmt.Errorf("%w: %s", ErrLink, link)
	}
	if len(ip) < 1 {
		return Packet{}, ErrShort
	}
	switch ip[0] >> 4 {
	case 4:
		return decodeIPv4(ip)
	case 6:
		return decodeIPv6(ip)
	}
	return Packet{}, ErrNotTCP
}

func decodeIPv4(b []byte) (Packet, error) {
	if len(b) < 20 {
		return Packet{}, ErrShort
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return Packet{}, ErrShort
	}
	if b[9] != 6 {
		return Packet{}, ErrNotTCP
	}
	if frag := binary.BigEndian.Uint16(b[6:8]); frag&0x3fff != 0 {
		return Packet{}, ErrFragment
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	// A total length of zero comes from captures taken before TCP
	// segmentation offload filled it in; trust the frame then.
	if total == 0 {
		total = len(b)
	}
	if total < ihl {
		return Packet{}, ErrShort
	}
	p := Packet{
		Src: netip.AddrFrom4([4]byte(b[12:16])),
		Dst: netip.AddrFrom4([4]byte(b[16:20])),
		TTL: b[8],
	}
	return p, decodeTCP(&p, b[ihl:], total-ihl)
}

func decodeIPv6(b []byte) (Packet, error) {
	if len(b) < 40 {
		return Packet{}, ErrShort
	}
	p := Packet{
		Src: netip.AddrFrom16([16]byte(b[8:24])),
		Dst: netip.AddrFrom16([16]byte(b[24:40])),
		TTL: b[7],
	}
	n := int(binary.BigEndian.Uint16(b[4:6]))
	if n == 0 {
		n = len(b) - 40
	}
	next := b[6]
	b = b[40:]
	// Walk the extension headers that may sit before TCP.
	for range 8 {
		switch next {
		case 6:
			return p, decodeTCP(&p, b, n)
		case 0, 43, 60:
			if len(b) < 8 {
				return Packet{}, ErrShort
			}
			h := (int(b[1]) + 1) * 8
			if len(b) < h || n < h {
				return Packet{}, ErrShort
			}
			next, b, n = b[0], b[h:], n-h
		case 44:
			return Packet{}, ErrFragment
		default:
			return Packet{}, ErrNotTCP
		}
	}
	return Packet{}, ErrNotTCP
}

// decodeTCP reads the TCP header from b; segLen is the segment length the
// IP header gives.
func decodeTCP(p *Packet, b []byte, segLen int) error {
	if len(b) < 20 {
		return ErrShort
	}
	p.SrcPort = binary.BigEndian.Uint16(b[0:2])
	p.DstPort = binary.BigEndian.Uint16(b[2:4])
	p.Seq = binary.BigEndian.Uint32(b[4:8])
	p.Ack = binary.BigEndian.Uint32(b[8:12])
	off := int(b[12]>>4) * 4
	p.Flags = Flags(b[13])
	p.Window = binary.BigEndian.Uint16(b[14:16])
	if off < 20 || len(b) < off || segLen < off {
		return ErrShort
	}
	p.Len = segLen - off
	p.Payload = b[off:min(len(b), segLen)]
	return nil
}
