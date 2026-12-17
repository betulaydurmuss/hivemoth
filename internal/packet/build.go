package packet

import (
	"encoding/binary"
	"net/netip"
)

// Segment describes a TCP segment to build.
type Segment struct {
	Src, Dst netip.AddrPort
	// TTL defaults to 64.
	TTL      uint8
	Seq, Ack uint32
	Flags    Flags
	// Window defaults to 64240.
	Window  uint16
	Payload []byte
}

// MACOf gives an address a stable documentation MAC address
// (00:00:5e:00:53:xx), taken from its last byte.
func MACOf(a netip.Addr) [6]byte {
	s := a.AsSlice()
	return [6]byte{0x00, 0x00, 0x5e, 0x00, 0x53, s[len(s)-1]}
}

// Ethernet builds an Ethernet frame holding the segment.
func Ethernet(s Segment) []byte {
	ip := IP(s)
	b := make([]byte, 14, 14+len(ip))
	dst, src := MACOf(s.Dst.Addr()), MACOf(s.Src.Addr())
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	et := uint16(0x0800)
	if s.Src.Addr().Is6() {
		et = 0x86dd
	}
	binary.BigEndian.PutUint16(b[12:14], et)
	return append(b, ip...)
}

// IP builds the IPv4 or IPv6 packet of the segment, with checksums. A SYN
// carries the options of a common stack: MSS, SACK permitted, timestamps
// and window scale.
func IP(s Segment) []byte {
	ttl := s.TTL
	if ttl == 0 {
		ttl = 64
	}
	win := s.Window
	if win == 0 {
		win = 64240
	}
	var opts []byte
	if s.Flags.Has(SYN) {
		opts = []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7}
	}
	hl := 20 + len(opts)
	tcp := make([]byte, hl+len(s.Payload))
	binary.BigEndian.PutUint16(tcp[0:2], s.Src.Port())
	binary.BigEndian.PutUint16(tcp[2:4], s.Dst.Port())
	binary.BigEndian.PutUint32(tcp[4:8], s.Seq)
	binary.BigEndian.PutUint32(tcp[8:12], s.Ack)
	tcp[12] = byte(hl/4) << 4
	tcp[13] = byte(s.Flags)
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(tcp[20:], opts)
	copy(tcp[hl:], s.Payload)
	src, dst := s.Src.Addr().AsSlice(), s.Dst.Addr().AsSlice()
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo(src, dst, len(tcp)), tcp))

	if s.Src.Addr().Is4() {
		h := make([]byte, 20, 20+len(tcp))
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:4], uint16(20+len(tcp))) //nolint:gosec // segments built here are small
		h[6] = 0x40                                             // don't fragment
		h[8] = ttl
		h[9] = 6
		copy(h[12:16], src)
		copy(h[16:20], dst)
		binary.BigEndian.PutUint16(h[10:12], checksum(0, h))
		return append(h, tcp...)
	}
	h := make([]byte, 40, 40+len(tcp))
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(tcp))) //nolint:gosec // segments built here are small
	h[6] = 6
	h[7] = ttl
	copy(h[8:24], src)
	copy(h[24:40], dst)
	return append(h, tcp...)
}

func pseudo(src, dst []byte, n int) uint32 {
	var sum uint32
	for _, b := range [][]byte{src, dst} {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	return sum + 6 + uint32(n) //nolint:gosec // n is a segment length
}

func checksum(sum uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // folded to 16 bits above
}
