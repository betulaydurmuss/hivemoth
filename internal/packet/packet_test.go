package packet

import (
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

func TestMACOf(t *testing.T) {
	if m := MACOf(netip.MustParseAddr("192.0.2.77")); m != [6]byte{0, 0, 0x5e, 0, 0x53, 77} {
		t.Fatal(m)
	}
}
