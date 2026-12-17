package policy

import (
	"bytes"
	"errors"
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

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestLoadErrors(t *testing.T) {
	for in, want := range map[string]string{
		"network":                           "p:1: network needs at least one prefix",
		"network 192.0.2.1/24":              "p:1: prefix 192.0.2.1/24 has host bits set; did you mean 192.0.2.0/24?",
		"network x":                         `p:1: "x" is not a prefix`,
		"network 192.0.2.0/24 192.0.2.0/24": "p:1: network 192.0.2.0/24 is listed twice",
		"broker":                            "p:1: broker needs at least one address and port",
		"broker 192.0.2.10":                 `p:1: "192.0.2.10" is not an address and port`,
		"broker 192.0.2.10:0":               `p:1: "192.0.2.10:0" is not an address and port`,
		"writer cmd/#":                      "p:1: writer needs a topic filter and at least one prefix",
		"writer cmd/#/x 192.0.2.0/24":       `p:1: "cmd/#/x" is not a topic filter`,
		"writer a/# 192.0.2.0/24\nwriter a/# 192.0.2.0/24": "p:2: writer a/# is listed twice",
		"writer a/# nope":              `p:1: "nope" is not a prefix`,
		"retain":                       "p:1: retain needs at least one topic filter",
		"retain a+":                    `p:1: "a+" is not a topic filter`,
		"anonymous":                    "p:1: anonymous takes one value",
		"anonymous maybe":              `p:1: anonymous takes allow or deny, not "maybe"`,
		"plaintext-auth yes":           `p:1: plaintext-auth takes allow or deny, not "yes"`,
		"tls-ports":                    "p:1: tls-ports needs at least one port",
		"tls-ports 0":                  `p:1: "0" is not a port`,
		"max-rate x":                   `p:1: max-rate takes publishes a second, such as 20, not "x"`,
		"max-rate 1 2":                 "p:1: max-rate takes one value",
		"max-payload 0":                `p:1: max-payload takes a size such as 512, 64KiB or 1MiB up to 256MiB, not "0"`,
		"max-payload 300MiB":           `p:1: max-payload takes a size`,
		"max-payload":                  "p:1: max-payload takes one value",
		"\n\nfirewall on":              `p:3: unknown statement "firewall"`,
		strings.Repeat("x", maxLine+1): "p:1: line longer than",
	} {
		_, err := Load(strings.NewReader(in), "p")
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%.40q: %v", in, err)
		}
	}
	if _, err := Load(failReader{}, "p"); err == nil || err.Error() != "p: disk on fire" {
		t.Fatal(err)
	}
	for in, want := range map[string]int{"512": 512, "64KiB": 64 << 10, "2MiB": 2 << 20} {
		if n, err := Size(in); err != nil || n != want {
			t.Errorf("%s: %d %v", in, n, err)
		}
	}
	for n, want := range map[int]string{512: "512", 64 << 10: "64KiB", 3 << 20: "3MiB", 1500: "1500"} {
		if SizeText(n) != want {
			t.Errorf("%d: %s", n, SizeText(n))
		}
	}
}

func TestFormatRoundTrip(t *testing.T) {
	p, err := Load(strings.NewReader(example), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Format(&b, p, "Drafted from plant.pcap.\nCheck each line."); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "# Drafted from plant.pcap.\n# Check each line.\n\nnetwork ") {
		t.Fatal(b.String())
	}
	back, err := Load(&b, "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, p) {
		t.Fatalf("got  %+v\nwant %+v", back, p)
	}
	var e bytes.Buffer
	if err := Format(&e, &Policy{}, ""); err != nil || e.String() != "" {
		t.Fatalf("%q %v", e.String(), err)
	}
}
