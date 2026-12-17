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
}
