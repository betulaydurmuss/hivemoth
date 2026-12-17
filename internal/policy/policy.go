// Package policy reads what MQTT on a network is meant to look like: its
// subnets, the brokers clients may use, who may publish on which topics,
// where retained messages belong and how much traffic is normal.
//
//	# The plant floor.
//	network 192.0.2.0/24 2001:db8:5::/64
//
//	# The brokers clients may use.
//	broker 192.0.2.10:1883 192.0.2.10:8883
//
//	# Who may publish where: a topic filter and the addresses allowed.
//	writer cmd/# 192.0.2.20/32
//	writer site/# 192.0.2.0/24
//
//	# Topics where retained messages belong.
//	retain site/+/+/status
//
//	# No anonymous sessions, no passwords in the clear, and limits.
//	anonymous deny
//	plaintext-auth deny
//	tls-ports 8883
//	max-rate 20
//	max-payload 64KiB
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/hivemoth/internal/mqtt"
)

// Defaults used when a policy does not say, or there is none.
const (
	DefaultMaxRate    = 50
	DefaultMaxPayload = 256 << 10
)

// DefaultTLSPorts are the ports where MQTT runs inside TLS without a
// policy.
var DefaultTLSPorts = []uint16{8883}

// Writer lets the addresses in some prefixes publish on the topics a
// filter matches.
type Writer struct {
	Filter   string         `json:"filter"`
	Prefixes []netip.Prefix `json:"prefixes"`
}

// Policy is a parsed policy file. Zero values mean "not said".
type Policy struct {
	Source   string           `json:"source"`
	Networks []netip.Prefix   `json:"networks"`
	Brokers  []netip.AddrPort `json:"brokers"`
	Writers  []Writer         `json:"writers"`
	Retain   []string         `json:"retain"`
	// Anonymous and PlaintextAuth are "allow", "deny" or empty.
	Anonymous     string   `json:"anonymous,omitempty"`
	PlaintextAuth string   `json:"plaintextAuth,omitempty"`
	TLSPorts      []uint16 `json:"tlsPorts"`
	// MaxRate is publishes a second from one client; MaxPayload is bytes.
	MaxRate    int `json:"maxRate,omitempty"`
	MaxPayload int `json:"maxPayload,omitempty"`
}

// Limits are the settings in force: the policy's, or the defaults.
type Limits struct {
	AllowAnonymous     bool     `json:"allowAnonymous"`
	AllowPlaintextAuth bool     `json:"allowPlaintextAuth"`
	TLSPorts           []uint16 `json:"tlsPorts"`
	MaxRate            int      `json:"maxRate"`
	MaxPayload         int      `json:"maxPayload"`
}

// Limits returns the settings of p, which may be nil.
func (p *Policy) Limits() Limits {
	l := Limits{TLSPorts: DefaultTLSPorts, MaxRate: DefaultMaxRate, MaxPayload: DefaultMaxPayload}
	if p == nil {
		return l
	}
	l.AllowAnonymous = p.Anonymous == "allow"
	l.AllowPlaintextAuth = p.PlaintextAuth == "allow"
	if len(p.TLSPorts) > 0 {
		l.TLSPorts = p.TLSPorts
	}
	if p.MaxRate > 0 {
		l.MaxRate = p.MaxRate
	}
	if p.MaxPayload > 0 {
		l.MaxPayload = p.MaxPayload
	}
	return l
}

func within(prs []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(prs, func(pr netip.Prefix) bool { return pr.Contains(a) })
}

// Local reports whether a lies in one of the networks.
func (p *Policy) Local(a netip.Addr) bool { return p != nil && within(p.Networks, a) }

// KnownBroker reports whether a broker is listed. A policy that lists no
// broker knows them all.
func (p *Policy) KnownBroker(a netip.AddrPort) bool {
	if p == nil || len(p.Brokers) == 0 {
		return true
	}
	a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	return slices.Contains(p.Brokers, a)
}

// MayWrite reports whether a client at a may publish on topic. When no
// writer statement matches the topic, anyone may, and the filters
// returned are empty; otherwise they name the statements that govern it.
func (p *Policy) MayWrite(topic string, a netip.Addr) (bool, []string) {
	if p == nil {
		return true, nil
	}
	var filters []string
	ok := false
	for _, w := range p.Writers {
		if mqtt.Match(w.Filter, topic) {
			filters = append(filters, w.Filter)
			ok = ok || within(w.Prefixes, a)
		}
	}
	return ok || len(filters) == 0, filters
}

// MayRetain reports whether a retained message on topic is expected. A
// policy without retain statements expects them anywhere.
func (p *Policy) MayRetain(topic string) bool {
	if p == nil || len(p.Retain) == 0 {
		return true
	}
	return slices.ContainsFunc(p.Retain, func(f string) bool { return mqtt.Match(f, topic) })
}

const maxLine = 64 << 10

// Load reads a policy. The first problem is returned as "source:line:
// message" and nothing is loaded.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Networks: []netip.Prefix{}, Brokers: []netip.AddrPort{}, Writers: []Writer{}, Retain: []string{}, TLSPorts: []uint16{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxLine)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.Index(text, " #"); i >= 0 {
			text = text[:i]
		}
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			continue
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s:%d: line longer than %d bytes", source, line+1, maxLine)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string) error {
	one := func() (string, error) {
		if len(f) != 2 {
			return "", fmt.Errorf("%s takes one value", f[0])
		}
		return f[1], nil
	}
	switch f[0] {
	case "network":
		if len(f) < 2 {
			return errors.New("network needs at least one prefix")
		}
		for _, s := range f[1:] {
			pr, err := prefix(s)
			if err != nil {
				return err
			}
			if slices.Contains(p.Networks, pr) {
				return fmt.Errorf("network %s is listed twice", pr)
			}
			p.Networks = append(p.Networks, pr)
		}
		return nil
	case "broker":
		if len(f) < 2 {
			return errors.New("broker needs at least one address and port")
		}
		for _, s := range f[1:] {
			a, err := netip.ParseAddrPort(s)
			if err != nil || a.Port() == 0 {
				return fmt.Errorf("%q is not an address and port such as 192.0.2.10:1883", s)
			}
			a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
			if !slices.Contains(p.Brokers, a) {
				p.Brokers = append(p.Brokers, a)
			}
		}
		return nil
	case "writer":
		if len(f) < 3 {
			return errors.New("writer needs a topic filter and at least one prefix")
		}
		if !mqtt.ValidFilter(f[1]) {
			return fmt.Errorf("%q is not a topic filter such as site/+/temp or cmd/#", f[1])
		}
		if slices.ContainsFunc(p.Writers, func(w Writer) bool { return w.Filter == f[1] }) {
			return fmt.Errorf("writer %s is listed twice", f[1])
		}
		w := Writer{Filter: f[1]}
		for _, s := range f[2:] {
			pr, err := prefix(s)
			if err != nil {
				return err
			}
			w.Prefixes = append(w.Prefixes, pr)
		}
		p.Writers = append(p.Writers, w)
		return nil
	case "retain":
		if len(f) < 2 {
			return errors.New("retain needs at least one topic filter")
		}
		for _, s := range f[1:] {
			if !mqtt.ValidFilter(s) {
				return fmt.Errorf("%q is not a topic filter such as site/+/status", s)
			}
			if !slices.Contains(p.Retain, s) {
				p.Retain = append(p.Retain, s)
			}
		}
		return nil
	case "anonymous", "plaintext-auth":
		v, err := one()
		if err != nil {
			return err
		}
		if v != "allow" && v != "deny" {
			return fmt.Errorf("%s takes allow or deny, not %q", f[0], v)
		}
		if f[0] == "anonymous" {
			p.Anonymous = v
		} else {
			p.PlaintextAuth = v
		}
		return nil
	case "tls-ports":
		if len(f) < 2 {
			return errors.New("tls-ports needs at least one port")
		}
		for _, s := range f[1:] {
			n, err := strconv.ParseUint(s, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("%q is not a port", s)
			}
			if !slices.Contains(p.TLSPorts, uint16(n)) {
				p.TLSPorts = append(p.TLSPorts, uint16(n))
			}
		}
		return nil
	case "max-rate":
		v, err := one()
		if err != nil {
			return err
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 1000000 {
			return fmt.Errorf("max-rate takes publishes a second, such as 20, not %q", v)
		}
		p.MaxRate = n
		return nil
	case "max-payload":
		v, err := one()
		if err != nil {
			return err
		}
		n, err := Size(v)
		if err != nil {
			return err
		}
		p.MaxPayload = n
		return nil
	}
	return fmt.Errorf("unknown statement %q", f[0])
}

// Size reads a size in bytes: 512, 64KiB or 1MiB.
func Size(v string) (int, error) {
	mul := 1
	n := v
	if s, ok := strings.CutSuffix(v, "KiB"); ok {
		n, mul = s, 1<<10
	} else if s, ok := strings.CutSuffix(v, "MiB"); ok {
		n, mul = s, 1<<20
	}
	x, err := strconv.Atoi(n)
	if err != nil || x <= 0 || x > (256<<20)/mul {
		return 0, fmt.Errorf("max-payload takes a size such as 512, 64KiB or 1MiB up to 256MiB, not %q", v)
	}
	return x * mul, nil
}

// SizeText writes a size as max-payload takes it.
func SizeText(n int) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return strconv.Itoa(n>>20) + "MiB"
	case n >= 1<<10 && n%(1<<10) == 0:
		return strconv.Itoa(n>>10) + "KiB"
	}
	return strconv.Itoa(n)
}

func prefix(s string) (netip.Prefix, error) {
	pr, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a prefix such as 192.0.2.0/24", s)
	}
	if pr.Masked() != pr {
		return netip.Prefix{}, fmt.Errorf("prefix %s has host bits set; did you mean %s?", s, pr.Masked())
	}
	return pr, nil
}

// Format writes a policy in the form Load reads, with a comment on top.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(comment), "\n") {
		if l != "" {
			fmt.Fprintf(&b, "# %s\n", l)
		}
	}
	block := func(lines ...string) {
		var kept []string
		for _, l := range lines {
			if l != "" {
				kept = append(kept, l)
			}
		}
		if len(kept) > 0 {
			b.WriteString("\n" + strings.Join(kept, "\n") + "\n")
		}
	}
	join := func(word string, vs []string) string {
		if len(vs) == 0 {
			return ""
		}
		return word + " " + strings.Join(vs, " ")
	}
	var nets, brokers []string
	for _, pr := range p.Networks {
		nets = append(nets, pr.String())
	}
	for _, a := range p.Brokers {
		brokers = append(brokers, a.String())
	}
	block(join("network", nets))
	block(join("broker", brokers))
	var writers []string
	for _, wr := range p.Writers {
		var prs []string
		for _, pr := range wr.Prefixes {
			prs = append(prs, pr.String())
		}
		writers = append(writers, "writer "+wr.Filter+" "+strings.Join(prs, " "))
	}
	block(writers...)
	block(join("retain", p.Retain))
	var ports []string
	for _, n := range p.TLSPorts {
		ports = append(ports, strconv.Itoa(int(n)))
	}
	anon, plain, rate, size := "", "", "", ""
	if p.Anonymous != "" {
		anon = "anonymous " + p.Anonymous
	}
	if p.PlaintextAuth != "" {
		plain = "plaintext-auth " + p.PlaintextAuth
	}
	if p.MaxRate > 0 {
		rate = "max-rate " + strconv.Itoa(p.MaxRate)
	}
	if p.MaxPayload > 0 {
		size = "max-payload " + SizeText(p.MaxPayload)
	}
	block(anon, plain, join("tls-ports", ports), rate, size)
	_, err := io.WriteString(w, b.String())
	return err
}
