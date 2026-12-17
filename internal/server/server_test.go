package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/hivemoth/internal/capture"
	"github.com/betulaydurmuss/hivemoth/internal/demo"
	"github.com/betulaydurmuss/hivemoth/internal/hive"
	"github.com/betulaydurmuss/hivemoth/internal/policy"
)

func demoBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTest(t *testing.T, token string, maxUpload int64) (*httptest.Server, *capture.Set) {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	set := capture.NewSet(hive.Options{Policy: p})
	c := set.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), bytes.NewReader(demoBytes(t))); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{Set: set, Token: token, MaxUpload: maxUpload, Heartbeat: 50 * time.Millisecond, Meta: Meta{Version: "test", Mode: "files"}}))
	t.Cleanup(srv.Close)
	return srv, set
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	return resp
}

func TestAPI(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	var meta struct {
		Version  string
		Uploads  bool
		Policy   bool
		Captures []capture.Info
	}
	resp := get(t, srv.URL+"/api/meta", &meta)
	if meta.Version != "test" || meta.Uploads || !meta.Policy || len(meta.Captures) != 1 {
		t.Fatalf("%+v", meta)
	}
	if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("headers")
	}
	var v struct {
		Summary  struct{ Sessions, Topics, Clients, Brokers, Bad int }
		Sessions []struct{ ID, State string }
		Topics   []struct{ Name string }
		Clients  []struct{ ID, Worst string }
		Brokers  []struct{ Addr string }
		Findings []struct{ Code string }
		Activity struct{ Published []int }
	}
	get(t, srv.URL+"/api/captures/1", &v)
	if v.Summary.Bad != 5 || len(v.Sessions) != 32 || len(v.Topics) != 28 || len(v.Clients) != 29 || len(v.Brokers) != 3 ||
		len(v.Findings) != 20 || len(v.Activity.Published) == 0 {
		t.Fatalf("%+v", v.Summary)
	}
	var sd struct {
		ID, ClientID  string
		Events        []struct{ Type string }
		Subscriptions []struct{ Filter, Granted string }
	}
	get(t, srv.URL+"/api/captures/1/sessions/s2", &sd)
	if sd.ID != "s2" || sd.ClientID != "dash-ops" || len(sd.Events) == 0 || len(sd.Subscriptions) != 2 || sd.Subscriptions[1].Granted != "not authorized" {
		t.Fatalf("%+v", sd)
	}
	var td struct {
		Name     string
		Writers  []struct{ Key string } `json:"writerUses"`
		Findings []struct{ Code string }
	}
	get(t, srv.URL+"/api/captures/1/topic?name=cmd%2Fline1%2Fstop", &td)
	if td.Name != "cmd/line1/stop" || len(td.Writers) != 1 || td.Writers[0].Key != "maint-laptop" || len(td.Findings) != 2 {
		t.Fatalf("%+v", td)
	}
	var cd struct {
		ID, Worst string
		Addrs     []string
	}
	get(t, srv.URL+"/api/captures/1/client?id=sensor-hall1-03", &cd)
	if cd.ID != "sensor-hall1-03" || cd.Worst != "bad" || len(cd.Addrs) != 2 {
		t.Fatalf("%+v", cd)
	}
	var bd struct {
		Addr        string
		TLS         bool
		TLSSessions int
	}
	get(t, srv.URL+"/api/captures/1/brokers/[::ffff:192.0.2.10]:8883", &bd)
	if bd.Addr != "192.0.2.10:8883" || !bd.TLS || bd.TLSSessions != 6 {
		t.Fatalf("%+v", bd)
	}
	var d Draft
	get(t, srv.URL+"/api/captures/1/learn", &d)
	if !strings.Contains(d.Text, "network 192.0.2.0/24") || !strings.Contains(d.Text, "writer site/#") ||
		len(d.Skipped) == 0 || !strings.Contains(d.Text, "check each one before you rely on it") {
		t.Fatalf("%+v", d)
	}
	var pv struct {
		Policy struct {
			Brokers []string
			Writers []struct{ Filter string }
		}
		Text string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if len(pv.Policy.Brokers) != 2 || len(pv.Policy.Writers) != 2 || !strings.Contains(pv.Text, "max-payload 128KiB") {
		t.Fatalf("%+v", pv)
	}
	var checks []struct{ Code string }
	get(t, srv.URL+"/api/checks", &checks)
	if len(checks) != len(hive.Checks) {
		t.Fatal(len(checks))
	}
	for path, code := range map[string]int{
		"/api/captures/9":                               http.StatusNotFound,
		"/api/captures/9/client?id=x":                   http.StatusNotFound,
		"/api/captures/1/client?id=nobody":              http.StatusNotFound,
		"/api/captures/1/client":                        http.StatusNotFound,
		"/api/captures/9/topic?name=a":                  http.StatusNotFound,
		"/api/captures/1/topic?name=no%2Fsuch":          http.StatusNotFound,
		"/api/captures/9/brokers/192.0.2.1:1883":        http.StatusNotFound,
		"/api/captures/1/brokers/192.0.2.1:1883":        http.StatusNotFound,
		"/api/captures/1/brokers/192.0.2.1":             http.StatusBadRequest,
		"/api/captures/1/brokers/[fe80::1%25eth0]:1883": http.StatusBadRequest,
		"/api/captures/9/sessions/s1":                   http.StatusNotFound,
		"/api/captures/1/sessions/s9999":                http.StatusNotFound,
		"/api/captures/1/report?format=pdf":             http.StatusBadRequest,
		"/healthz":                                      http.StatusOK,
		"/":                                             http.StatusOK,
	} {
		if r := get(t, srv.URL+path, nil); r.StatusCode != code {
			t.Errorf("%s: %d, want %d", path, r.StatusCode, code)
		}
	}
}
func TestNoPolicy(t *testing.T) {
	set := capture.NewSet(hive.Options{})
	srv := httptest.NewServer(New(Options{Set: set}))
	defer srv.Close()
	var pv struct {
		Policy *struct{}
		Text   string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if pv.Policy != nil || pv.Text != "" {
		t.Fatalf("%+v", pv)
	}
}

func TestReport(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	resp, err := http.Get(srv.URL + "/api/captures/1/report")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "# MQTT audit: demo.pcap") || !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="hivemoth-demo.md"`) {
		t.Fatalf("%s %s", resp.Header.Get("Content-Disposition"), b[:40])
	}
	r := get(t, srv.URL+"/api/captures/1/report?format=json", nil)
	if r.Header.Get("Content-Type") != "application/json" {
		t.Fatal(r.Header.Get("Content-Type"))
	}
	r = get(t, srv.URL+"/api/captures/1/report?format=table", nil)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
		t.Fatal(r.Header.Get("Content-Type"))
	}
}

func TestToken(t *testing.T) {
	srv, _ := newTest(t, "s3cret", 0)
	if r := get(t, srv.URL+"/api/meta", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=wrong", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=s3cret", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("query token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/meta", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer: %v %v", resp, err)
	}
	resp.Body.Close()
	// The page itself needs no token; it asks for one.
	if r := get(t, srv.URL+"/", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("page: %d", r.StatusCode)
	}
}

func post(t *testing.T, url string, body []byte) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestUpload(t *testing.T) {
	srv, set := newTest(t, "", 64<<20)
	code, m := post(t, srv.URL+"/api/captures?name=../../etc/other%20one.pcap", demoBytes(t))
	if code != http.StatusCreated || m["name"] != "other_one.pcap" || m["id"] != "2" {
		t.Fatalf("%d %v", code, m)
	}
	if len(set.Infos()) != 2 {
		t.Fatal("capture not added")
	}
	code, _ = post(t, srv.URL+"/api/captures?name=x", []byte("plain text, not packets"))
	if code != http.StatusUnsupportedMediaType || len(set.Infos()) != 2 {
		t.Fatalf("text upload: %d, %d captures", code, len(set.Infos()))
	}

	small, _ := newTest(t, "", 1000)
	if code, _ := post(t, small.URL+"/api/captures", demoBytes(t)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", code)
	}
	off, _ := newTest(t, "", 0)
	if code, _ := post(t, off.URL+"/api/captures", demoBytes(t)); code != http.StatusForbidden {
		t.Fatalf("uploads off: %d", code)
	}
}

func TestPolicyCheck(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	code, m := post(t, srv.URL+"/api/policy/check", []byte("network 192.0.2.0/24\nmax-rate 30\n"))
	if code != http.StatusOK || m["ok"] != true || m["policy"] == nil {
		t.Fatalf("%d %v", code, m)
	}
	code, m = post(t, srv.URL+"/api/policy/check", []byte("network 192.0.2.0/24\nmax-rate fast\n"))
	if code != http.StatusOK || m["ok"] != false || !strings.HasPrefix(m["error"].(string), "policy:2:") {
		t.Fatalf("%d %v", code, m)
	}
	if code, _ := post(t, srv.URL+"/api/policy/check", bytes.Repeat([]byte("#"), 70<<10)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("long body: %d", code)
	}
}

func TestStream(t *testing.T) {
	srv, set := newTest(t, "", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var events []string
	beat := false
	added := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event: ") {
			events = append(events, strings.TrimPrefix(line, "event: "))
			if !added {
				added = true
				set.Add("second", "x")
			}
		}
		if strings.HasPrefix(line, ": beat") {
			beat = true
		}
		if len(events) >= 2 && beat {
			break
		}
	}
	if len(events) < 2 || events[0] != "hello" || events[1] != "captures" || !beat {
		t.Fatalf("events %v beat %v", events, beat)
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{"": "capture", "a b.pcap": "a_b.pcap", `..\..\x.pcap`: "x.pcap", "/": "capture", strings.Repeat("a", 100): strings.Repeat("a", 80)}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}
