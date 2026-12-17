package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/betulaydurmuss/hivemoth/internal/pcap"
)

var (
	v4a = netip.MustParseAddrPort("192.0.2.10:51000")
	v4b = netip.MustParseAddrPort("203.0.113.20:443")
	v6a = netip.MustParseAddrPort("[2001:db8::10]:51002")
	v6b = netip.MustParseAddrPort("[2001:db8:5::20]:443")
)

func TestRoundTrip(t *testing.T) {
	for _, s := range []Segment{
		{Src: v4a, Dst: v4b, Seq: 1000, Ack: 2000, Flags: PSH | ACK, Payload: []byte("\x16\x03\x01hello")},
		{Src: v6a, Dst: v6b, TTL: 128, Seq: 7, Flags: SYN, Window: 65535},
	} {
		p, err := Decode(pcap.LinkEthernet, Ethernet(s))
		if err != nil {
			t.Fatal(err)
		}
		if p.Source() != s.Src || p.Destination() != s.Dst || string(p.Payload) != string(s.Payload) || p.Len != len(s.Payload) || p.Cut() {
			t.Fatalf("%+v", p)
		}
		ttl, win := s.TTL, s.Window
		if ttl == 0 {
			ttl = 64
		}
		if win == 0 {
			win = 64240
		}
		if p.TTL != ttl || p.Seq != s.Seq || p.Ack != s.Ack || p.Flags != s.Flags || p.Window != win {
			t.Fatalf("%+v", p)
		}
	}
}

func TestFlags(t *testing.T) {
	f := SYN | ACK
	if !f.Has(SYN) || f.Has(FIN) || f.String() != "SYN|ACK" || Flags(0).String() != "none" {
		t.Fatal(f)
	}
}

func TestChecksums(t *testing.T) {
	ip := IP(Segment{Src: v4a, Dst: v4b, Flags: SYN})
	if checksum(0, ip[:20]) != 0 {
		t.Fatal("IPv4 header checksum")
	}
	tcp := ip[20:]
	if checksum(pseudo(ip[12:16], ip[16:20], len(tcp)), tcp) != 0 {
		t.Fatal("TCP checksum")
	}
	ip6 := IP(Segment{Src: v6a, Dst: v6b, Payload: []byte{1, 2, 3}})
	if checksum(pseudo(ip6[8:24], ip6[24:40], len(ip6)-40), ip6[40:]) != 0 {
		t.Fatal("TCP over IPv6 checksum")
	}
}

func TestOtherLinks(t *testing.T) {
	ip := IP(Segment{Src: v4a, Dst: v4b, Payload: []byte{9}})
	vlan := Ethernet(Segment{Src: v4a, Dst: v4b, Payload: []byte{9}})
	vlan = append(vlan[:12:12], append([]byte{0x81, 0x00, 0x00, 0x07, 0x08, 0x00}, vlan[14:]...)...)
	sll := append(make([]byte, 16), ip...)
	binary.BigEndian.PutUint16(sll[14:16], 0x0800)
	sll2 := append(make([]byte, 20), ip...)
	binary.BigEndian.PutUint16(sll2[0:2], 0x0800)
	for _, c := range []struct {
		link pcap.LinkType
		b    []byte
	}{
		{pcap.LinkEthernet, vlan},
		{pcap.LinkRaw, ip},
		{pcap.LinkIPv4, ip},
		{pcap.LinkNull, append([]byte{2, 0, 0, 0}, ip...)},
		{pcap.LinkLoop, append([]byte{0, 0, 0, 2}, ip...)},
		{pcap.LinkLinuxSLL, sll},
		{pcap.LinkSLL2, sll2},
	} {
		p, err := Decode(c.link, c.b)
		if err != nil || p.Source() != v4a || len(p.Payload) != 1 {
			t.Errorf("%s: %+v %v", c.link, p, err)
		}
	}
	if _, err := Decode(pcap.LinkType(147), ip); !errors.Is(err, ErrLink) {
		t.Fatal(err)
	}
}

func TestNotTCPAndShort(t *testing.T) {
	ip := IP(Segment{Src: v4a, Dst: v4b, Payload: []byte{1, 2, 3, 4}})
	udp := append([]byte(nil), ip...)
	udp[9] = 17
	arp := Ethernet(Segment{Src: v4a, Dst: v4b})
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	for _, c := range []struct {
		link pcap.LinkType
		b    []byte
		want error
	}{
		{pcap.LinkRaw, udp, ErrNotTCP},
		{pcap.LinkEthernet, arp, ErrNotTCP},
		{pcap.LinkRaw, []byte{0x10}, ErrNotTCP},
		{pcap.LinkRaw, nil, ErrShort},
		{pcap.LinkRaw, ip[:30], ErrShort},
		{pcap.LinkRaw, ip[:10], ErrShort},
		{pcap.LinkEthernet, []byte{1, 2}, ErrShort},
		{pcap.LinkEthernet, append(make([]byte, 12), 0x81, 0x00, 1), ErrShort},
		{pcap.LinkNull, []byte{2}, ErrShort},
		{pcap.LinkLinuxSLL, make([]byte, 10), ErrShort},
		{pcap.LinkSLL2, make([]byte, 10), ErrShort},
		{pcap.LinkLinuxSLL, make([]byte, 30), ErrNotTCP},
		{pcap.LinkSLL2, make([]byte, 30), ErrNotTCP},
		{pcap.LinkRaw, IP(Segment{Src: v6a, Dst: v6b})[:30], ErrShort},
	} {
		if _, err := Decode(c.link, c.b); !errors.Is(err, c.want) {
			t.Errorf("%s %x: %v, want %v", c.link, c.b, err, c.want)
		}
	}
	bad := append([]byte(nil), ip...)
	bad[0] = 0x44 // header length 16
	if _, err := Decode(pcap.LinkRaw, bad); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	off := append([]byte(nil), ip...)
	off[32] = 0x40 // data offset 16
	if _, err := Decode(pcap.LinkRaw, off); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	total := append([]byte(nil), ip...)
	binary.BigEndian.PutUint16(total[2:4], 12)
	if _, err := Decode(pcap.LinkRaw, total); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
}

func TestCutPaddedAndZeroLength(t *testing.T) {
	ip := IP(Segment{Src: v4a, Dst: v4b, Payload: make([]byte, 48)})
	p, err := Decode(pcap.LinkRaw, ip[:52])
	if err != nil || !p.Cut() || p.Len != 48 || len(p.Payload) != 12 {
		t.Fatalf("%+v %v", p, err)
	}
	// Ethernet pads short frames; the padding is not payload.
	padded := append(Ethernet(Segment{Src: v4a, Dst: v4b, Flags: ACK}), 0, 0, 0, 0, 0, 0)
	if p, err = Decode(pcap.LinkEthernet, padded); err != nil || len(p.Payload) != 0 || p.Len != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	binary.BigEndian.PutUint16(ip[2:4], 0)
	if p, err = Decode(pcap.LinkRaw, ip); err != nil || p.Len != 48 {
		t.Fatalf("%+v %v", p, err)
	}
	ip6 := IP(Segment{Src: v6a, Dst: v6b, Payload: make([]byte, 8)})
	binary.BigEndian.PutUint16(ip6[4:6], 0)
	if p, err = Decode(pcap.LinkRaw, ip6); err != nil || p.Len != 8 {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestFragmentsAndExtensions(t *testing.T) {
	ip := IP(Segment{Src: v4a, Dst: v4b, Payload: make([]byte, 8)})
	for _, frag := range []uint16{0x2000, 0x0010} {
		b := append([]byte(nil), ip...)
		binary.BigEndian.PutUint16(b[6:8], frag)
		if _, err := Decode(pcap.LinkRaw, b); !errors.Is(err, ErrFragment) {
			t.Fatal(frag, err)
		}
	}

	ip6 := IP(Segment{Src: v6a, Dst: v6b, Payload: make([]byte, 8)})
	withExt := func(ext []byte) []byte {
		b := append([]byte(nil), ip6[:40]...)
		b[6] = ext[len(ext)-1]
		ext = ext[:len(ext)-1]
		binary.BigEndian.PutUint16(b[4:6], uint16(len(ext)+len(ip6)-40)) //nolint:gosec // small
		return append(append(b, ext...), ip6[40:]...)
	}
	hop := withExt([]byte{6, 0, 0, 0, 0, 0, 0, 0, 0})
	if p, err := Decode(pcap.LinkRaw, hop); err != nil || p.Source() != v6a || p.Len != 8 {
		t.Fatalf("%+v %v", p, err)
	}
	frag := withExt([]byte{6, 0, 0x00, 0x01, 0, 0, 0, 1, 44})
	if _, err := Decode(pcap.LinkRaw, frag); !errors.Is(err, ErrFragment) {
		t.Fatal(err)
	}
	other := withExt([]byte{17, 0, 0, 0, 0, 0, 0, 0, 60})
	if _, err := Decode(pcap.LinkRaw, other); !errors.Is(err, ErrNotTCP) {
		t.Fatal(err)
	}
	cut := withExt([]byte{6, 4, 0, 0, 0, 0, 0, 0, 0})
	if _, err := Decode(pcap.LinkRaw, cut); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	loop := append([]byte(nil), ip6[:40]...)
	loop[6] = 0
	for range 9 {
		loop = append(loop, 0, 0, 0, 0, 0, 0, 0, 0)
	}
	binary.BigEndian.PutUint16(loop[4:6], uint16(len(loop)-40)) //nolint:gosec // small
	if _, err := Decode(pcap.LinkRaw, loop); !errors.Is(err, ErrNotTCP) {
		t.Fatal(err)
	}
	if _, err := Decode(pcap.LinkRaw, withExt([]byte{6, 0, 0, 0, 0, 0, 0, 0})[:44]); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
}

func TestMACOf(t *testing.T) {
	if m := MACOf(netip.MustParseAddr("192.0.2.77")); m != [6]byte{0, 0, 0x5e, 0, 0x53, 77} {
		t.Fatal(m)
	}
}
