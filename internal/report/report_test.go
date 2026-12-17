package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/hivemoth/internal/capture"
	"github.com/betulaydurmuss/hivemoth/internal/demo"
	"github.com/betulaydurmuss/hivemoth/internal/hive"
	"github.com/betulaydurmuss/hivemoth/internal/policy"
)

var (
	demoView capture.View
	demoCap  *capture.Capture
)

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		c := capture.New("1", "demo.pcap", "demo.pcap", hive.Options{Policy: p})
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func contains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: hive.Bad}); len(got) != 5 || got[len(got)-1].Level != hive.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Level: hive.Warn}); len(got) != 17 {
		t.Fatal(len(got))
	}
	if got := Pick(fs, Options{Code: "unauthorized-publish"}); len(got) != 2 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(),
		"demo.pcap  ethernet  4685 frames over 9m59s, policy demo.policy: open to misuse or under attack",
		"32 sessions (21 accepted, 11 refused) from 29 clients to 3 brokers, 6 sessions over TLS; 28 topics",
		"MQTT 3.1 1, 3.1.1 27, 5.0 4; 1 unreadable",
		"network 192.0.2.0/24",
		"findings: 5 bad, 12 warn, 3 info",
		"LEVEL  FINDING",
		"client sensor-hall1-03",
		"host 198.51.100.66")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Level: hive.Bad}); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Summary  hive.Summary   `json:"summary"`
		Findings []hive.Finding `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &j); err != nil || len(j.Findings) != 5 || j.Summary.Sessions != 32 {
		t.Fatal(err, j.Summary)
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "session-takeover"}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# MQTT audit: demo.pcap", "no policy", "## Brokers", "| 203.0.113.50:1883 (outside) | plain | not listed |",
		"## Clients", "| historian |", "### bad:", "*What to do:*")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "malformed", Level: hive.Bad}); err != nil || !strings.Contains(b.String(), "None.") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Audit(&b, capture.View{}, "", Options{Format: Table}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), ": clean") {
		t.Fatal(err, b.String())
	}
	if Audit(&b, v, "", Options{Format: "xml"}) == nil {
		t.Fatal("bad format accepted")
	}
}

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		s    hive.Summary
		want string
	}{
		{hive.Summary{Bad: 1, Warn: 2}, "open to misuse or under attack"},
		{hive.Summary{Warn: 1}, "needs attention"},
		{hive.Summary{Info: 3}, "clean"},
		{hive.Summary{}, "clean"},
	} {
		if got := Verdict(c.s); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
	if Worst(hive.Summary{Info: 1}) != hive.Info || Worst(hive.Summary{}) != "" {
		t.Fatal("worst")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	for name, fn := range map[string]func(string) (string, error){
		"sessions": func(f string) (string, error) {
			var b bytes.Buffer
			err := Sessions(&b, v.Sessions, f)
			return b.String(), err
		},
		"topics": func(f string) (string, error) {
			var b bytes.Buffer
			err := Topics(&b, v.Topics, f)
			return b.String(), err
		},
		"clients": func(f string) (string, error) {
			var b bytes.Buffer
			err := Clients(&b, v.Clients, f)
			return b.String(), err
		},
		"brokers": func(f string) (string, error) {
			var b bytes.Buffer
			err := Brokers(&b, v.Brokers, f)
			return b.String(), err
		},
		"checks": func(f string) (string, error) {
			var b bytes.Buffer
			err := Checks(&b, f)
			return b.String(), err
		},
	} {
		want := map[string][]string{
			"sessions": {"SESSION", "line-ctl", "refused (bad user name or password)", "closed by broker", "reset by broker"},
			"topics":   {"TOPIC", "cam/12/snapshot", "300.0 KB", "site/hall1/press-07/vib", "0/19/0"},
			"clients":  {"CLIENT", "sensor-hall1-03", "198.51.100.70", "vendor-remote", "(outside)"},
			"brokers":  {"BROKER", "192.0.2.10:8883", "TLS", "203.0.113.50:1883 (outside)", "not listed"},
			"checks":   {"LEVEL", "unauthorized-publish", "policy"},
		}[name]
		out, err := fn(Table)
		if err != nil {
			t.Fatal(err)
		}
		contains(t, out, want...)
		if out, err := fn(Markdown); err != nil || !strings.HasPrefix(out, "| ") && !strings.HasPrefix(out, "## ") {
			t.Errorf("%s markdown: %v\n%s", name, err, out)
		}
		out, err = fn(JSON)
		if err != nil || !json.Valid([]byte(out)) {
			t.Errorf("%s json: %v", name, err)
		}
		if _, err := fn("xml"); err == nil {
			t.Errorf("%s: bad format accepted", name)
		}
	}
	var b bytes.Buffer
	if err := Checks(&b, Markdown); err != nil || !strings.Contains(b.String(), "## unauthorized-publish (bad, needs a policy)") {
		t.Fatal(err, b.String())
	}
}

func TestDetailPages(t *testing.T) {
	view(t)
	var takeover string
	for _, x := range demoView.Sessions {
		if x.Client == "sensor-hall1-03" && x.Addr == "198.51.100.70" {
			takeover = x.ID
		}
	}
	s, ok := demoCap.Session(takeover)
	if !ok {
		t.Fatal("no session")
	}
	var b bytes.Buffer
	if err := SessionDetail(&b, s, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "session "+takeover, `"sensor-hall1-03" from 198.51.100.70`, "MQTT 3.1.1", "client disconnected",
		"PACKETS", "CONNECT", "site/hall1/sensor-hall1-03/temp", "QoS 0", "bad   session-takeover")
	b.Reset()
	if err := SessionDetail(&b, s, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Session "+takeover, "## Packets", "- **bad**")
	dash, _ := demoCap.Session("s2")
	b.Reset()
	if err := SessionDetail(&b, dash, Table); err != nil || !strings.Contains(b.String(), "SUBSCRIPTIONS") || !strings.Contains(b.String(), "not authorized") {
		t.Fatal(err, b.String())
	}
	big := demoView.Sessions[0]
	for _, x := range demoView.Sessions {
		if x.Client == "historian" {
			big = x
		}
	}
	h, _ := demoCap.Session(big.ID)
	b.Reset()
	if err := SessionDetail(&b, h, Table); err != nil || !strings.Contains(b.String(), "more packets not kept") {
		t.Fatal(err, h.Omitted)
	}

	tp, _ := demoCap.Topic("cmd/line1/stop")
	b.Reset()
	if err := TopicDetail(&b, tp, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "topic cmd/line1/stop", "1 set, 0 cleared", "WRITERS", "maint-laptop", "READERS", "historian", "#", "RECENT MESSAGES", "now",
		"unexpected-retain", "unauthorized-publish")
	cam, _ := demoCap.Topic("cam/12/snapshot")
	b.Reset()
	if err := TopicDetail(&b, cam, Markdown); err != nil || !strings.Contains(b.String(), "hex ff d8 ff 00") {
		t.Fatal(err, b.String())
	}

	c, _ := demoCap.Client("sensor-hall1-03")
	b.Reset()
	if err := ClientDetail(&b, c, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "client sensor-hall1-03", "192.0.2.103, 198.51.100.70", "3, 0 refused", "TOPICS WRITTEN", "SESSIONS", "session-takeover")

	br, _ := demoCap.Broker(netip.MustParseAddrPort("203.0.113.50:1883"))
	b.Reset()
	if err := BrokerDetail(&b, br, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "broker 203.0.113.50:1883", "outside the network, not listed in the policy", "plain MQTT", "gateway-36", "unknown-broker")
	tls, _ := demoCap.Broker(netip.MustParseAddrPort("192.0.2.10:8883"))
	b.Reset()
	if err := BrokerDetail(&b, tls, Markdown); err != nil || !strings.Contains(b.String(), "MQTT over TLS, not readable") || strings.Contains(b.String(), "## Clients") {
		t.Fatal(err, b.String())
	}
	for _, fn := range []func() error{
		func() error { return SessionDetail(&b, s, JSON) },
		func() error { return TopicDetail(&b, tp, JSON) },
		func() error { return ClientDetail(&b, c, JSON) },
		func() error { return BrokerDetail(&b, br, JSON) },
	} {
		b.Reset()
		if err := fn(); err != nil || !json.Valid(b.Bytes()) {
			t.Fatal(err)
		}
	}
	if SessionDetail(&b, s, "xml") == nil || TopicDetail(&b, tp, "xml") == nil || ClientDetail(&b, c, "xml") == nil || BrokerDetail(&b, br, "xml") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestHelpers(t *testing.T) {
	if mdEscape("a|b*c_d`e<f\ng\\") != `a\|b\*c\_d\`+"`"+`e&lt;f g\\` {
		t.Fatal(mdEscape("a|b*c_d`e<f\ng\\"))
	}
	if plural(1, "reply") != "1 reply" || plural(2, "reply") != "2 replies" || plural(3, "host") != "3 hosts" {
		t.Fatal("plural")
	}
	if clockTime(time.Time{}) != "-" || Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(90*time.Second) != "1m30s" {
		t.Fatal(Dur(1500 * time.Microsecond))
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b +1" || orDash("") != "-" || secs(0) != "-" || yes(true) != "yes" || yes(false) != "no" {
		t.Fatal("list")
	}
	if size(12) != "12 B" || size(2048) != "2.0 KB" || size(3<<20) != "3.0 MB" {
		t.Fatal("size")
	}
	if subject(hive.Finding{Kind: hive.KindTopic, Subject: "a/b"}) != "topic a/b" {
		t.Fatal("subject")
	}
	if Audit(failWriter{}, view(t), "", Options{Format: Table}) == nil {
		t.Fatal("write error lost")
	}
}
