package policy

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var example = `# The plant floor.
network 192.0.2.0/24 2001:db8:5::/64

broker 192.0.2.10:1883 192.0.2.10:8883 192.0.2.10:1883

writer cmd/#  192.0.2.20/32   # the line controller
writer site/# 192.0.2.0/24 2001:db8:5::/64
retain site/+/+/status $SYS/#

anonymous deny
plaintext-auth allow
tls-ports 8883 443 8883
max-rate 20
max-payload 64KiB
`

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(example), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	want := &Policy{
		Source:    "site.policy",
		Networks:  pfx("192.0.2.0/24", "2001:db8:5::/64"),
		Brokers:   []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:1883"), netip.MustParseAddrPort("192.0.2.10:8883")},
		Writers:   []Writer{{"cmd/#", pfx("192.0.2.20/32")}, {"site/#", pfx("192.0.2.0/24", "2001:db8:5::/64")}},
		Retain:    []string{"site/+/+/status", "$SYS/#"},
		Anonymous: "deny", PlaintextAuth: "allow",
		TLSPorts: []uint16{8883, 443}, MaxRate: 20, MaxPayload: 64 << 10,
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got  %+v\nwant %+v", p, want)
	}
	a := netip.MustParseAddr
	if !p.Local(a("::ffff:192.0.2.9")) || p.Local(a("198.51.100.1")) {
		t.Fatal("Local")
	}
	if !p.KnownBroker(netip.MustParseAddrPort("[::ffff:192.0.2.10]:1883")) || p.KnownBroker(netip.MustParseAddrPort("203.0.113.50:1883")) {
		t.Fatal("KnownBroker")
	}
	if ok, fs := p.MayWrite("cmd/line1/stop", a("192.0.2.20")); !ok || !slices.Equal(fs, []string{"cmd/#"}) {
		t.Fatal(ok, fs)
	}
	if ok, fs := p.MayWrite("cmd/line1/stop", a("192.0.2.31")); ok || !slices.Equal(fs, []string{"cmd/#"}) {
		t.Fatal(ok, fs)
	}
	if ok, fs := p.MayWrite("other/topic", a("198.51.100.66")); !ok || fs != nil {
		t.Fatal(ok, fs)
	}
	if !p.MayRetain("site/hall1/sensor-07/status") || p.MayRetain("site/hall1/temp") || !p.MayRetain("$SYS/broker/uptime") {
		t.Fatal("MayRetain")
	}
	l := p.Limits()
	if l.AllowAnonymous || !l.AllowPlaintextAuth || l.MaxRate != 20 || l.MaxPayload != 64<<10 || !slices.Equal(l.TLSPorts, []uint16{8883, 443}) {
		t.Fatalf("%+v", l)
	}
}

func TestLimitsDefault(t *testing.T) {
	var p *Policy
	l := p.Limits()
	if l.AllowAnonymous || l.AllowPlaintextAuth || l.MaxRate != DefaultMaxRate || l.MaxPayload != DefaultMaxPayload || !slices.Equal(l.TLSPorts, DefaultTLSPorts) {
		t.Fatalf("%+v", l)
	}
	if p.Local(netip.MustParseAddr("192.0.2.1")) || !p.KnownBroker(netip.MustParseAddrPort("203.0.113.5:1883")) || !p.MayRetain("x") {
		t.Fatal("nil policy")
	}
	if ok, fs := p.MayWrite("x", netip.MustParseAddr("192.0.2.1")); !ok || fs != nil {
		t.Fatal(ok)
	}
	empty, err := Load(strings.NewReader("anonymous allow\n"), "e")
	if err != nil {
		t.Fatal(err)
	}
	if l := empty.Limits(); !l.AllowAnonymous || l.MaxRate != DefaultMaxRate || !empty.KnownBroker(netip.MustParseAddrPort("203.0.113.5:1883")) {
		t.Fatalf("%+v", l)
	}
}
