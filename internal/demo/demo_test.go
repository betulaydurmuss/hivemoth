package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/hivemoth/internal/hive"
	"github.com/betulaydurmuss/hivemoth/internal/packet"
	"github.com/betulaydurmuss/hivemoth/internal/pcap"
	"github.com/betulaydurmuss/hivemoth/internal/policy"
)

func run(t *testing.T, withPolicy bool) *hive.Hive {
	t.Helper()
	var o hive.Options
	if withPolicy {
		p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o.Policy = p
	}
	h := hive.New(o)
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		h.Add(p, Start.Add(f.At))
	}
	return h
}

func found(h *hive.Hive) map[string][]string {
	m := map[string][]string{}
	for _, f := range h.Findings() {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	return m
}

func TestEveryCheckIsFound(t *testing.T) {
	got := found(run(t, true))
	for _, c := range hive.Checks {
		if len(got[c.Code]) == 0 {
			t.Errorf("%s not found", c.Code)
		}
	}
	want := map[string][]string{
		"unauthorized-publish":  {"sensor-hall1-03", "maint-laptop"},
		"plaintext-credentials": {"hmi-panel-1"},
		"password-guessing":     {"198.51.100.66"},
		"session-takeover":      {"sensor-hall1-03"},
		"anonymous-session":     {"192.0.2.34"},
		"auth-refused":          {"192.0.2.33"},
		"wildcard-subscribe":    {"historian"},
		"outside-client":        {"vendor-remote", "sensor-hall1-03"},
		"unknown-broker":        {"203.0.113.50:1883"},
		"unexpected-retain":     {"cmd/line1/stop"},
		"publish-flood":         {"vibration-07"},
		"oversized-payload":     {"cam/12/snapshot"},
		"qos-unfinished":        {"arm-04"},
		"keepalive-missed":      {"door-08"},
		"malformed":             {"192.0.2.41"},
		"subscribe-refused":     {"dash-ops"},
		"old-protocol":          {"legacy-plc"},
		"no-keepalive":          {"legacy-plc"},
	}
	for code, subjects := range want {
		if !slices.Equal(got[code], subjects) {
			t.Errorf("%s: %v", code, got[code])
		}
	}
	if len(got) != len(want) {
		t.Errorf("%v", got)
	}
}

func TestPicture(t *testing.T) {
	h := run(t, true)
	s := h.Summary()
	if s.TLSSessions != 6 || s.Brokers != 3 || s.Malformed != 1 || s.Refused != 11 || s.Bad != 5 || s.Versions["3.1"] != 1 || s.Versions["5.0"] != 4 ||
		s.Published < 800 || s.Delivered < 1800 || s.Duration < 590 || !slices.Equal(s.Networks, []string{"192.0.2.0/24"}) {
		t.Fatalf("%+v", s)
	}
	td, ok := h.Topic("site/hall1/sensor-hall1-03/temp")
	if !ok || len(td.Topic.Writers) != 1 || len(td.Readers) != 4 {
		t.Fatalf("%+v", td)
	}
	speed, ok := h.Topic("cmd/line1/speed")
	if !ok || speed.Published != 19 || speed.QoS[1] != 19 || speed.Delivered != 19 {
		t.Fatalf("%+v", speed)
	}
	cd, ok := h.Client("vibration-07")
	if !ok || cd.Peak != 80 || cd.Worst != hive.Warn {
		t.Fatalf("%+v", cd)
	}
	tw, _ := h.Client("sensor-hall1-03")
	if len(tw.Addrs) != 2 || tw.Sessions != 3 || tw.Worst != hive.Bad {
		t.Fatalf("%+v", tw)
	}
	bs := h.Brokers()
	if bs[0].Addr != "192.0.2.10:1883" || !bs[0].Known || bs[1].Addr != "192.0.2.10:8883" || bs[1].TLSSessions != 6 || bs[2].Known {
		t.Fatalf("%+v", bs)
	}
	a := h.Activity()
	if a.Step != 1 || len(a.Published) < 600 {
		t.Fatalf("%v", a.Step)
	}
}

func TestWithoutPolicy(t *testing.T) {
	h := run(t, false)
	got := found(h)
	for _, code := range []string{"unauthorized-publish", "unknown-broker", "unexpected-retain", "outside-client"} {
		if len(got[code]) != 0 {
			t.Errorf("%s without a policy", code)
		}
	}
	if !slices.Equal(got["oversized-payload"], []string{"cam/12/snapshot"}) || len(got["publish-flood"]) != 1 {
		t.Fatalf("%v", got)
	}
	d := h.Learn()
	var b bytes.Buffer
	if err := policy.Format(&b, d.Policy, "draft"); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(strings.NewReader(b.String()), "draft"); err != nil {
		t.Fatal(err)
	}
	if len(d.Policy.Writers) == 0 || len(d.Skipped) == 0 {
		t.Fatalf("%+v", d)
	}
}

func TestPolicyNamesTheDemo(t *testing.T) {
	p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Brokers) != 2 || len(p.Writers) != 2 || p.MaxRate != 40 || p.MaxPayload != 128<<10 {
		t.Fatalf("%+v", p)
	}
	if ok, _ := p.MayWrite("cmd/line1/speed", ctlHost); !ok {
		t.Fatal("the controller may not write")
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 4000 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatal("not sorted")
		}
		if a[i].At < 0 || a[i].At >= Length {
			t.Fatal("outside the capture", a[i].At)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != pcap.LinkEthernet || count == 0 && !p.Time.Equal(Start.Add(Frames()[0].At)) {
			t.Fatalf("%+v", p)
		}
		count++
	}
	if count != n {
		t.Fatal(count, n)
	}
	if _, err := WritePcap(failWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1000, func(pcap.Packet) {
			n++
			if n == 50 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("replay did not stop")
	}
	if n < 50 || n > 20000 {
		t.Fatal(n)
	}
	m := 0
	Replay(context.Background(), 1e9, func(pcap.Packet) { m++ })
	if m != len(Frames()) {
		t.Fatal(m)
	}
	// Speed 0 means real time; a cancelled replay returns at once.
	Replay(ctx, 0, func(pcap.Packet) { t.Fatal("frame after cancel") })
}
