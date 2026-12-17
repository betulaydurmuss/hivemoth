package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/hivemoth/internal/demo"
	"github.com/betulaydurmuss/hivemoth/internal/pcap"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// demoFiles writes the demo capture and its policy.
func demoFiles(t *testing.T) (pcapFile, policyFile string) {
	t.Helper()
	dir := t.TempDir()
	pcapFile, policyFile = filepath.Join(dir, "demo.pcap"), filepath.Join(dir, "demo.policy")
	if code, out, stderr := call("demo", "-o", pcapFile, "-policy-out", policyFile); code != 0 {
		t.Fatal(out, stderr)
	}
	return pcapFile, policyFile
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "audit") || !strings.Contains(stderr, "never sends a packet") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "hivemoth dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	for _, args := range [][]string{
		{"audit"}, {"sessions"}, {"topics"}, {"clients"}, {"brokers"}, {"learn"}, {"policy"},
		{"session", "x.pcap"}, {"topic", "-name", "a/b"}, {"client", "-id", "x"}, {"broker", "-addr", "192.0.2.1:1883"},
	} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestAudit(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("audit", "-policy", pol, file)
	if code != 0 || !strings.Contains(out, "open to misuse or under attack") || !strings.Contains(out, "unauthorized-publish") ||
		!strings.Contains(out, "policy demo.policy") || !strings.Contains(out, "session-takeover") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("audit", "-format", "json", "-code", "publish-flood", file)
	var v struct {
		Summary  struct{ Sessions int }
		Findings []struct{ Code, Subject string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Summary.Sessions != 32 || len(v.Findings) != 1 || v.Findings[0].Subject != "vibration-07" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("audit", "-policy", pol, "-fail-on", "bad", file); code != 1 {
		t.Fatal("a publish the policy does not allow should fail -fail-on bad")
	}
	for _, args := range [][]string{{"-fail-on", "info"}, {"-level", "loud"}, {"-code", "nope"}, {"-format", "xml"}, {"-policy", filepath.Join(t.TempDir(), "none")}} {
		if code, _, stderr := call(append(append([]string{"audit"}, args...), file)...); code != 1 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
	code, out, _ = call("audit", "-format", "markdown", "-limit", "1", file, filepath.Join(filepath.Dir(file), "*.pcap"))
	if code != 0 || !strings.Contains(out, "# MQTT audit: 2 captures") {
		t.Fatalf("two files: %d\n%s", code, out)
	}
}

func TestAuditStdin(t *testing.T) {
	file, pol := demoFiles(t)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old; f.Close() }()
	if code, out, _ := call("topics", "-policy", pol, "-"); code != 0 || !strings.Contains(out, "cmd/line1/stop") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("audit", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("audit", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("audit", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	file, _ := demoFiles(t)
	data, _ := os.ReadFile(file)
	cut := filepath.Join(dir, "cut.pcap")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("audit", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "LEVEL") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestDetails(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("session", "-policy", pol, "-id", "s2", file)
	if code != 0 || !strings.Contains(out, "session s2") || !strings.Contains(out, "SUBSCRIPTIONS") || !strings.Contains(out, "PACKETS") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("session", "-id", "nope", file); code != 1 || !strings.Contains(stderr, "run sessions") {
		t.Fatal(stderr)
	}
	code, out, _ = call("topic", "-policy", pol, "-name", "cmd/line1/stop", "-format", "json", file)
	if code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, `"key": "maint-laptop"`) {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("topic", "-name", "no/such", file); code != 1 || !strings.Contains(stderr, "run topics") {
		t.Fatal(stderr)
	}
	code, out, _ = call("client", "-policy", pol, "-id", "sensor-hall1-03", file)
	if code != 0 || !strings.Contains(out, "client sensor-hall1-03") || !strings.Contains(out, "session-takeover") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("client", "-id", "nobody", file); code != 1 || !strings.Contains(stderr, "run clients") {
		t.Fatal(stderr)
	}
	code, out, _ = call("broker", "-policy", pol, "-addr", "[::ffff:203.0.113.50]:1883", file)
	if code != 0 || !strings.Contains(out, "broker 203.0.113.50:1883") || !strings.Contains(out, "unknown-broker") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("broker", "-addr", "192.0.2.10:1884", file); code != 1 || !strings.Contains(stderr, "run brokers") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("broker", "-addr", "192.0.2.10", file); code != 1 || !strings.Contains(stderr, "-addr") {
		t.Fatal(stderr)
	}
	if code, out, _ := call("clients", "-policy", pol, "-format", "markdown", file); code != 0 || !strings.Contains(out, "| vendor-remote | 198.51.100.80 (outside) |") {
		t.Fatal(out)
	}
	if code, out, _ := call("brokers", file); code != 0 || !strings.Contains(out, "192.0.2.10:8883") {
		t.Fatal(out)
	}
	if code, out, _ := call("sessions", "-format", "json", file); code != 0 || !strings.Contains(out, `"client": "dash-ops"`) {
		t.Fatal(out)
	}
}

func TestNoMQTT(t *testing.T) {
	dir := t.TempDir()
	eth := filepath.Join(dir, "eth.pcap")
	var b bytes.Buffer
	w, _ := pcap.NewWriter(&b, pcap.LinkEthernet)
	_ = w.Write(demo.Start, make([]byte, 60))
	_ = os.WriteFile(eth, b.Bytes(), 0o600)
	code, _, stderr := call("sessions", eth)
	if code != 0 || !strings.Contains(stderr, "tcp port 1883") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestLearnAndPolicy(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, stderr := call("learn", file)
	if code != 0 || !strings.Contains(out, "broker 192.0.2.10:1883 192.0.2.10:8883 203.0.113.50:1883") || !strings.Contains(out, "writer cmd/# 192.0.2.20/32 192.0.2.44/32") ||
		!strings.Contains(stderr, "left out hmi-panel-1: password sent without TLS") || !strings.Contains(out, "network 192.0.2.0/24") {
		t.Fatalf("%d\n%s\n%s", code, out, stderr)
	}
	learned := filepath.Join(t.TempDir(), "learned.policy")
	if code, out, _ := call("learn", "-o", learned, file); code != 0 || !strings.Contains(out, "3 brokers and") {
		t.Fatal(out)
	}
	// A learned policy reads back.
	if code, out, _ := call("policy", "-check", learned); code != 0 || !strings.Contains(out, "learned.policy: 1 network, 3 brokers,") {
		t.Fatal(out)
	}
	if code, out, _ := call("policy", "-example"); code != 0 || out != demo.Policy {
		t.Fatal(out)
	}
	want := "demo.policy: 1 network, 2 brokers, 2 writers; anonymous sessions flagged, passwords without TLS flagged; at most 40 publishes a second and 128KiB a payload."
	if code, out, _ := call("policy", "-check", pol); code != 0 || !strings.Contains(out, want) {
		t.Fatal(out)
	}
	bad := filepath.Join(t.TempDir(), "bad.policy")
	_ = os.WriteFile(bad, []byte("network 192.0.2.0/24\nmax-rate loud\n"), 0o600)
	if code, _, stderr := call("policy", "-check", bad); code != 1 || !strings.Contains(stderr, "bad.policy:2") {
		t.Fatal(stderr)
	}
	// Nothing to learn from a capture with nothing in it.
	empty := filepath.Join(t.TempDir(), "empty.pcap")
	data, _ := os.ReadFile(file)
	_ = os.WriteFile(empty, data[:24], 0o600)
	if code, _, stderr := call("learn", empty); code != 1 || !strings.Contains(stderr, "nothing to learn") {
		t.Fatal(stderr)
	}
}

func TestChecks(t *testing.T) {
	if code, out, _ := call("checks"); code != 0 || !strings.Contains(out, "session-takeover") {
		t.Fatal(out)
	}
	if code, _, _ := call("checks", "-format", "csv"); code != 1 {
		t.Fatal("bad format")
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcap")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "frames to") || strings.Contains(stdout, "policy") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 40_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-policy", "x", "-no-policy"); code != 1 || !strings.Contains(stderr, "contradict") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", "-policy", filepath.Join(t.TempDir(), "missing.policy")); code != 1 {
		t.Fatal("missing policy")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8768", "a b"); got != "http://127.0.0.1:8768/?token=a+b" {
		t.Fatal(got)
	}
	if count(1, "broker") != "1 broker" || count(2, "writer") != "2 writers" {
		t.Fatal(count(2, "writer"))
	}
}
