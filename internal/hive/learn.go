package hive

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/betulaydurmuss/hivemoth/internal/policy"
)

// Skip is something learn left out of a draft, and why.
type Skip struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Draft is a policy drafted from a capture, with what was left out.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// maxRetain is how many retained topics are listed one by one before
// learn lists their first level instead.
const maxRetain = 12

// Learn drafts a policy from a capture of a healthy network: its
// networks and brokers, who wrote under each first topic level, where
// retained messages were set and the traffic limits with room to spare.
// Clients with serious findings are left out of the writers.
func (h *Hive) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Networks: h.networks(), Brokers: []netip.AddrPort{}, Writers: []policy.Writer{}, Retain: []string{}, TLSPorts: []uint16{}},
		Skipped: []Skip{}}
	skip := func(what, why string) { d.Skipped = append(d.Skipped, Skip{what, why}) }
	fs := h.derive()

	blame := map[string]string{}
	for _, f := range fs {
		if f.Kind == KindClient && f.Level == Bad && blame[f.Subject] == "" {
			blame[f.Subject] = strings.ToLower(f.Title[:1]) + f.Title[1:]
		}
	}
	for _, k := range sortedKeys(blame) {
		skip(k, blame[k])
	}

	for _, b := range h.Brokers() {
		if b.Sessions-b.Refused > 0 || b.TLSSessions > 0 {
			d.Policy.Brokers = append(d.Policy.Brokers, netip.MustParseAddrPort(b.Addr))
		}
	}
	slices.SortFunc(d.Policy.Brokers, netip.AddrPort.Compare)

	// Writers by first level.
	levels := map[string][]netip.Addr{}
	maxSize := 0
	var retained []string
	for _, name := range sortedKeys(h.topics) {
		t := h.topics[name]
		first, _, _ := strings.Cut(name, "/")
		for pk := range t.by {
			if blame[pk.client] == "" && !slices.Contains(levels[first], pk.addr) {
				levels[first] = append(levels[first], pk.addr)
			}
		}
		if _, ok := levels[first]; !ok {
			levels[first] = nil
		}
		maxSize = max(maxSize, t.maxSize)
		// A retained message counts only when a client that is not left
		// out set it.
		for pk := range t.retainBy {
			if blame[pk.client] == "" {
				retained = append(retained, name)
				break
			}
		}
	}
	for _, lvl := range sortedKeys(levels) {
		addrs := levels[lvl]
		if len(addrs) == 0 {
			skip(lvl+"/#", "only clients with findings wrote there")
			continue
		}
		slices.SortFunc(addrs, netip.Addr.Compare)
		w := policy.Writer{Filter: lvl + "/#"}
		for _, a := range addrs {
			bits := 32
			if a.Is6() {
				bits = 128
			}
			pr, _ := a.Prefix(bits)
			w.Prefixes = append(w.Prefixes, pr)
		}
		if len(w.Prefixes) > 8 {
			w.Prefixes = widen(addrs)
		}
		d.Policy.Writers = append(d.Policy.Writers, w)
	}

	if len(retained) > maxRetain {
		var firsts []string
		for _, name := range retained {
			first, _, _ := strings.Cut(name, "/")
			firsts = append(firsts, first+"/#")
		}
		retained = sortedSet(firsts)
	}
	d.Policy.Retain = append(d.Policy.Retain, retained...)

	anon, plain := false, false
	for _, x := range h.sess {
		anon = anon || x.state() == "accepted" && !x.connect.HasUsername
		plain = plain || x.connect.HasPassword
	}
	d.Policy.Anonymous, d.Policy.PlaintextAuth = "deny", "deny"
	if anon {
		d.Policy.Anonymous = ""
		skip("anonymous deny", "brokers let clients in without a user name: turn that off, then add the line")
	}
	if plain {
		d.Policy.PlaintextAuth = ""
		skip("plaintext-auth deny", "passwords were sent without TLS: move the clients to TLS, then add the line")
	}

	rate := 0
	for _, m := range h.clientSecs {
		rate = max(rate, peak(m))
	}
	if rate > 0 {
		d.Policy.MaxRate = max(10, rate*2)
	}
	if maxSize > 0 {
		d.Policy.MaxPayload = max(1<<10, (maxSize*2+1023)/1024*1024)
	}
	return d
}

// widen turns many addresses into the /24 or /64 networks that hold them.
func widen(addrs []netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		bits := 24
		if a.Is6() {
			bits = 64
		}
		pr, _ := a.Prefix(bits)
		if !slices.Contains(out, pr) {
			out = append(out, pr)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Text writes a draft as a policy file, with a note on what was left
// out.
func (d Draft) Text(source string) string {
	var b strings.Builder
	comment := fmt.Sprintf("Drafted by hivemoth from %s.\nEvery writer and broker listed was seen in the capture: check each one before you rely on it.", source)
	if len(d.Skipped) > 0 {
		comment += "\nLeft out:"
		for _, s := range d.Skipped {
			comment += fmt.Sprintf("\n  %s: %s", s.What, s.Why)
		}
	}
	_ = policy.Format(&b, d.Policy, comment)
	return b.String()
}
