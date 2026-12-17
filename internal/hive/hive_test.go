package hive

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/hivemoth/internal/mqtt"
	"github.com/betulaydurmuss/hivemoth/internal/packet"
	"github.com/betulaydurmuss/hivemoth/internal/pcap"
	"github.com/betulaydurmuss/hivemoth/internal/policy"
)

var t0 = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

const broker = "192.0.2.10:1883"

// lab plays TCP connections into an analysis.
type lab struct {
	t    *testing.T
	h    *Hive
	at   time.Time
	port uint16
}

func newLab(t *testing.T, opt Options) *lab {
	return &lab{t: t, h: New(opt), at: t0, port: 50000}
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func (l *lab) send(src, dst netip.AddrPort, seq, ack uint32, flags packet.Flags, payload []byte) {
	l.t.Helper()
	p, err := packet.Decode(pcap.LinkRaw, packet.IP(packet.Segment{Src: src, Dst: dst, Seq: seq, Ack: ack, Flags: flags, Payload: payload}))
	if err != nil {
		l.t.Fatal(err)
	}
	l.h.Add(p, l.at)
}

// tcp is one connection of the lab.
type tcp struct {
	l      *lab
	c, b   netip.AddrPort
	cs, bs uint32
	v      uint8
}

// open makes the TCP handshake from a client to a broker.
func (l *lab) open(client, brk string, v uint8) *tcp {
	l.t.Helper()
	l.port++
	c := &tcp{l: l, c: netip.AddrPortFrom(netip.MustParseAddr(client), l.port), b: ap(brk), cs: 1000, bs: 900000, v: v}
	l.send(c.c, c.b, c.cs, 0, packet.SYN, nil)
	l.send(c.b, c.c, c.bs, c.cs+1, packet.SYN|packet.ACK, nil)
	c.cs++
	c.bs++
	return c
}

// raw sends bytes one way, in segments of at most 1400 bytes.
func (c *tcp) raw(fromClient bool, b []byte) *tcp {
	c.l.t.Helper()
	for len(b) > 0 {
		k := min(1400, len(b))
		if fromClient {
			c.l.send(c.c, c.b, c.cs, c.bs, packet.PSH|packet.ACK, b[:k])
			c.cs += uint32(k) //nolint:gosec // small
		} else {
			c.l.send(c.b, c.c, c.bs, c.cs, packet.PSH|packet.ACK, b[:k])
			c.bs += uint32(k) //nolint:gosec // small
		}
		b = b[k:]
	}
	return c
}

func (c *tcp) marshal(ps []mqtt.Packet) []byte {
	var b []byte
	for _, p := range ps {
		b = append(b, mqtt.Marshal(p, c.v)...)
	}
	return b
}

func (c *tcp) up(ps ...mqtt.Packet) *tcp   { c.l.t.Helper(); return c.raw(true, c.marshal(ps)) }
func (c *tcp) down(ps ...mqtt.Packet) *tcp { c.l.t.Helper(); return c.raw(false, c.marshal(ps)) }

func (c *tcp) wait(d time.Duration) *tcp {
	c.l.at = c.l.at.Add(d)
	return c
}

// close ends the connection from one side with FIN or RST.
func (c *tcp) close(fromClient bool, f packet.Flags) {
	c.l.t.Helper()
	if fromClient {
		c.l.send(c.c, c.b, c.cs, c.bs, f|packet.ACK, nil)
	} else {
		c.l.send(c.b, c.c, c.bs, c.cs, f|packet.ACK, nil)
	}
	c.l.at = c.l.at.Add(100 * time.Millisecond)
}

func connect(id, user string, password bool, keepAlive uint16, v uint8) mqtt.Packet {
	proto := "MQTT"
	if v == mqtt.V31 {
		proto = "MQIsdp"
	}
	return mqtt.Packet{Type: mqtt.TypeConnect, Connect: &mqtt.Connect{Protocol: proto, Level: v, Clean: true, KeepAlive: keepAlive, ClientID: id,
		HasUsername: user != "", Username: user, HasPassword: password, Password: "example-only"}}
}

func ack(code uint8) mqtt.Packet { return mqtt.Packet{Type: mqtt.TypeConnAck, Code: code} }

func pub(topic string, qos uint8, retain bool, id uint16, payload string) mqtt.Packet {
	return mqtt.Packet{Type: mqtt.TypePublish, Topic: topic, QoS: qos, Retain: retain, ID: id, Payload: []byte(payload)}
}

func subscribe(id uint16, filters ...string) mqtt.Packet {
	p := mqtt.Packet{Type: mqtt.TypeSubscribe, ID: id}
	for _, f := range filters {
		p.Filters = append(p.Filters, mqtt.Filter{Topic: f, QoS: 1})
	}
	return p
}

func suback(id uint16, codes ...uint8) mqtt.Packet {
	return mqtt.Packet{Type: mqtt.TypeSubAck, ID: id, Codes: codes}
}

func simple(t uint8, id uint16) mqtt.Packet { return mqtt.Packet{Type: t, ID: id} }

func codes(fs []Finding) map[string][]string {
	m := map[string][]string{}
	for _, f := range fs {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	return m
}

func find(t *testing.T, fs []Finding, code string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Code == code {
			return f
		}
	}
	t.Fatalf("no %s in %v", code, codes(fs))
	return Finding{}
}

// sensor plays a well-behaved sensor: it connects with a user name,
// subscribes to its command topic, publishes readings and disconnects.
func sensor(l *lab, addr, id string) {
	c := l.open(addr, broker, mqtt.V311)
	c.up(connect(id, "sensor", false, 60, mqtt.V311)).wait(5 * time.Millisecond).down(ack(0))
	c.up(subscribe(1, "site/hall1/"+id+"/cmd")).down(suback(1, 1))
	for i := range 3 {
		c.wait(10 * time.Second).up(pub("site/hall1/"+id+"/temp", 0, false, 0, `{"c":21.`+string(rune('0'+i))+`}`))
	}
	c.up(pub("site/hall1/"+id+"/status", 1, true, 2, "online")).down(simple(mqtt.TypePubAck, 2))
	c.down(pub("site/hall1/"+id+"/cmd", 0, false, 0, "calibrate"))
	c.wait(10 * time.Second).up(simple(mqtt.TypePingReq, 0)).down(simple(mqtt.TypePingResp, 0))
	c.up(simple(mqtt.TypeDisconnect, 0)).close(true, packet.FIN)
}

func TestCleanSession(t *testing.T) {
	l := newLab(t, Options{})
	sensor(l, "192.0.2.21", "sensor-21")
	h := l.h
	if fs := h.Findings(); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
	s := h.Summary()
	if s.Sessions != 1 || s.Accepted != 1 || s.Clients != 1 || s.Brokers != 1 || s.Topics != 3 || s.Published != 4 || s.Delivered != 1 ||
		s.Retained != 1 || s.Versions["3.1.1"] != 1 || s.MQTTFrames != s.Frames || !slices.Equal(s.Networks, []string{"192.0.2.0/24"}) || s.Duration < 40 {
		t.Fatalf("%+v", s)
	}
	ss := h.Sessions()
	if len(ss) != 1 || ss[0].ID != "s1" || ss[0].Client != "sensor-21" || ss[0].State != "accepted" || ss[0].Ended != "client disconnected" ||
		ss[0].Published != 4 || ss[0].Delivered != 1 || ss[0].Filters != 1 || ss[0].Username != "sensor" || ss[0].KeepAlive != 60 || ss[0].Up == 0 || ss[0].Down == 0 {
		t.Fatalf("%+v", ss)
	}
	d, ok := h.Session("s1")
	if !ok || d.ClientID != "sensor-21" || d.Password || d.Pings != 1 || d.Unfinished != 0 || d.Setup <= 0 ||
		len(d.Subscriptions) != 1 || d.Subscriptions[0].Granted != "QoS 1" || len(d.Events) != 13 || d.Events[0].Type != "CONNECT" ||
		!strings.Contains(d.Events[0].Note, `client id "sensor-21", keep alive 60s, user sensor`) || d.Events[1].Note != "accepted" || d.Events[3].Note != "QoS 1" {
		t.Fatalf("%+v", d)
	}
	for _, id := range []string{"", "x", "s0", "s2"} {
		if _, ok := h.Session(id); ok {
			t.Fatal(id)
		}
	}
	ts := h.Topics()
	if len(ts) != 3 || ts[0].Name != "site/hall1/sensor-21/cmd" || ts[0].Delivered != 1 || ts[0].Published != 0 || !slices.Equal(ts[0].Readers, []string{"sensor-21"}) {
		t.Fatalf("%+v", ts)
	}
	td, ok := h.Topic("site/hall1/sensor-21/temp")
	if !ok || td.Published != 3 || td.QoS != [3]int{3, 0, 0} || td.MinSize != 10 || td.AvgSize != 10 || !slices.Equal(td.Topic.Writers, []string{"sensor-21"}) ||
		len(td.Samples) != 3 || td.Samples[0].Preview != `{"c":21.2}` || !td.Samples[0].Text || td.Peak != 1 || len(td.Series.Counts) == 0 {
		t.Fatalf("%+v", td)
	}
	if _, ok := h.Topic("nope"); ok {
		t.Fatal("topic")
	}
	cs := h.Clients()
	if len(cs) != 1 || cs[0].ID != "sensor-21" || !cs[0].Local || cs[0].Topics != 2 || !slices.Equal(cs[0].Filters, []string{"site/hall1/sensor-21/cmd"}) {
		t.Fatalf("%+v", cs)
	}
	cd, ok := h.Client("sensor-21")
	if !ok || len(cd.Wrote) != 2 || cd.Wrote[0].Key != "site/hall1/sensor-21/temp" || cd.Peak != 2 || len(cd.Recent) != 1 {
		t.Fatalf("%+v", cd)
	}
	if _, ok := h.Client("nobody"); ok {
		t.Fatal("client")
	}
	bs := h.Brokers()
	if len(bs) != 1 || bs[0].Addr != broker || !bs[0].Local || !bs[0].Known || bs[0].TLS || bs[0].Clients != 1 || bs[0].Published != 4 {
		t.Fatalf("%+v", bs)
	}
	bd, ok := h.Broker(ap("[::ffff:192.0.2.10]:1883"))
	if !ok || len(bd.Clients) != 1 || bd.Clients[0].Key != "sensor-21" {
		t.Fatalf("%+v", bd)
	}
	if _, ok := h.Broker(ap("192.0.2.10:1884")); ok {
		t.Fatal("broker")
	}
	a := h.Activity()
	sum := func(xs []int) int {
		n := 0
		for _, x := range xs {
			n += x
		}
		return n
	}
	if a.Step != 1 || sum(a.Published) != 4 || sum(a.Delivered) != 1 || sum(a.Connects) != 1 || sum(a.Refused) != 0 {
		t.Fatalf("%+v", a)
	}
}

func TestEmpty(t *testing.T) {
	h := New(Options{})
	s := h.Summary()
	if s.Sessions != 0 || len(s.Networks) != 0 || s.Duration != 0 {
		t.Fatalf("%+v", s)
	}
	if len(h.Sessions()) != 0 || len(h.Topics()) != 0 || len(h.Clients()) != 0 || len(h.Brokers()) != 0 || len(h.Findings()) != 0 {
		t.Fatal("not empty")
	}
	if a := h.Activity(); len(a.Published) != 0 {
		t.Fatalf("%+v", a)
	}
	d := h.Learn()
	if len(d.Policy.Writers) != 0 || d.Policy.MaxRate != 0 {
		t.Fatalf("%+v", d)
	}
}

// seg sends one client segment at an offset from the current sequence
// number, without moving it.
func (c *tcp) seg(off uint32, b []byte) {
	c.l.t.Helper()
	c.l.send(c.c, c.b, c.cs+off, c.bs, packet.PSH|packet.ACK, b)
}

func TestReassembly(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.30", broker, mqtt.V311)
	hello := mqtt.Marshal(connect("cam-30", "cam", false, 30, mqtt.V311), mqtt.V311)
	// The second half first, then the first half twice.
	c.seg(10, hello[10:])
	c.seg(0, hello[:10])
	c.seg(0, hello[:10])
	c.cs += uint32(len(hello))
	c.down(ack(0))
	// A packet split across segments, with an overlapping retransmission.
	p := mqtt.Marshal(pub("cam/30/state", 0, false, 0, "recording"), mqtt.V311)
	c.seg(0, p[:5])
	c.seg(3, p[3:])
	c.cs += uint32(len(p))
	// A frame larger than hivemoth reads whole, then one more message.
	big := pub("cam/30/frame", 1, false, 7, strings.Repeat("x", 300000))
	c.up(big, pub("cam/30/state", 0, false, 0, "idle")).down(simple(mqtt.TypePubAck, 7))
	c.close(false, packet.RST)
	h := l.h
	td, ok := h.Topic("cam/30/frame")
	if !ok || td.Published != 1 || td.MaxSize != 300000 || td.Samples[0].Size != 300000 {
		t.Fatalf("%+v", td)
	}
	st, _ := h.Topic("cam/30/state")
	if st.Published != 2 || st.Samples[0].Preview != "idle" {
		t.Fatalf("%+v", st)
	}
	ss := h.Sessions()
	if len(ss) != 1 || ss[0].Ended != "reset by broker" || ss[0].Published != 3 {
		t.Fatalf("%+v", ss)
	}

	// A gap that never closes: the rest of the stream is not read.
	g := l.open("192.0.2.31", broker, mqtt.V311)
	g.up(connect("cam-31", "cam", false, 30, mqtt.V311)).down(ack(0))
	one := mqtt.Marshal(pub("cam/31/state", 0, false, 0, "x"), mqtt.V311)
	for i := range maxPending + 1 {
		g.seg(uint32(1000+i*len(one)), one) //nolint:gosec // small
	}
	g.cs += 1000
	g.up(pub("cam/31/state", 0, false, 0, "late"))
	if _, ok := h.Topic("cam/31/state"); ok {
		t.Fatal("read past a gap")
	}
	if s := h.Summary(); s.Sessions != 2 || s.Malformed != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestNotMQTT(t *testing.T) {
	l := newLab(t, Options{})
	web := l.open("192.0.2.40", "192.0.2.10:1883", mqtt.V311)
	web.raw(true, []byte("GET / HTTP/1.1\r\nHost: broker\r\n\r\n")).raw(false, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	// A broker that talks first, at length, is not MQTT either.
	chatty := l.open("192.0.2.41", "192.0.2.10:1883", mqtt.V311)
	chatty.raw(false, make([]byte, 5000))
	// A capture that starts in the middle of a session.
	mid := l.open("192.0.2.42", "192.0.2.10:1883", mqtt.V311)
	mid.up(pub("a/b", 0, false, 0, "1"), pub("a/b", 0, false, 0, "2"))
	// MQTT over TLS is counted, not read.
	sec := l.open("192.0.2.43", "192.0.2.10:8883", mqtt.V311)
	sec.raw(true, []byte{0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5})
	sec.close(true, packet.FIN)
	sec2 := l.open("192.0.2.44", "192.0.2.11:8883", mqtt.V311)
	sec2.raw(true, []byte{0x16, 0x03, 0x01})
	h := l.h
	s := h.Summary()
	if s.Sessions != 0 || s.TLSSessions != 2 || s.Brokers != 2 || s.Malformed != 0 || s.MQTTFrames != 0 {
		t.Fatalf("%+v", s)
	}
	bs := h.Brokers()
	if len(bs) != 2 || !bs[0].TLS || bs[0].TLSSessions != 1 || bs[0].Sessions != 0 || bs[0].First.IsZero() {
		t.Fatalf("%+v", bs)
	}
	bd, ok := h.Broker(ap("192.0.2.10:8883"))
	if !ok || bd.TLSSessions != 1 || len(bd.Clients) != 0 {
		t.Fatalf("%+v", bd)
	}
	if len(h.Findings()) != 0 {
		t.Fatalf("%+v", h.Findings())
	}
	// The same four-tuple used again starts a new connection.
	again := l.open("192.0.2.45", broker, mqtt.V311)
	again.up(connect("re", "u", false, 30, mqtt.V311)).down(ack(0)).close(true, packet.FIN)
	l.port--
	again = l.open("192.0.2.45", broker, mqtt.V311)
	again.up(connect("re", "u", false, 30, mqtt.V311)).down(ack(0))
	if n := len(h.Sessions()); n != 2 {
		t.Fatal(n)
	}
}

func TestCredentials(t *testing.T) {
	l := newLab(t, Options{})
	// A password in the clear, accepted.
	c := l.open("192.0.2.50", broker, mqtt.V311)
	c.up(connect("plc-50", "plc", true, 60, mqtt.V311)).down(ack(0))
	// An anonymous client.
	a := l.open("192.0.2.51", broker, mqtt.V5)
	a.up(connect("", "", false, 60, mqtt.V5)).down(ack(0))
	// Two refusals from one address, six from another with several users.
	for range 2 {
		r := l.open("192.0.2.52", broker, mqtt.V311)
		r.up(connect("hmi-52", "hmi", true, 60, mqtt.V311)).down(ack(4)).close(false, packet.FIN)
	}
	for i := range 6 {
		r := l.open("198.51.100.66", broker, mqtt.V5)
		r.up(connect("x"+string(rune('a'+i)), []string{"admin", "root", "mqtt"}[i%3], true, 60, mqtt.V5)).down(ack(0x86)).close(false, packet.FIN)
	}
	// No answer at all.
	l.open("192.0.2.53", broker, mqtt.V311).up(connect("quiet", "q", false, 60, mqtt.V311))
	fs := l.h.Findings()
	got := codes(fs)
	if !slices.Equal(got["plaintext-credentials"], []string{"plc-50"}) ||
		!slices.Equal(got["anonymous-session"], []string{"192.0.2.51"}) || !slices.Equal(got["auth-refused"], []string{"192.0.2.52"}) ||
		!slices.Equal(got["password-guessing"], []string{"198.51.100.66"}) {
		t.Fatalf("%v", got)
	}
	g := find(t, fs, "password-guessing")
	if g.Level != Bad || g.Count != 6 || g.Detail != "was refused 6 times by 192.0.2.10:1883 (bad user name or password) trying 3 user names: admin, root, mqtt" {
		t.Fatalf("%+v", g)
	}
	if p := find(t, fs, "plaintext-credentials"); p.Detail != "sent the password of plc in the clear to 192.0.2.10:1883 in 1 session" {
		t.Fatal(p.Detail)
	}
	s := l.h.Summary()
	if s.Refused != 8 || s.Accepted != 2 || s.Sessions != 11 || s.Versions["5.0"] != 7 {
		t.Fatalf("%+v", s)
	}
	ss := l.h.Sessions()
	if ss[2].Reason != "bad user name or password" || ss[2].State != "refused" || ss[2].Ended != "closed by broker" || ss[10].State != "no answer" || ss[10].Ended != "open" {
		t.Fatalf("%+v", ss)
	}
	if ss[1].Client != "192.0.2.51" || ss[2].Worst != Warn || ss[4].Worst != Bad {
		t.Fatalf("%+v", ss[1])
	}
	if a := l.h.Activity(); a.Refused[0] != 8 {
		t.Fatalf("%+v", a)
	}

	// A policy that allows both.
	p, err := policy.Load(strings.NewReader("anonymous allow\nplaintext-auth allow\n"), "p")
	if err != nil {
		t.Fatal(err)
	}
	l2 := newLab(t, Options{Policy: p})
	l2.open("192.0.2.50", broker, mqtt.V311).up(connect("plc-50", "plc", true, 60, mqtt.V311)).down(ack(0))
	l2.open("192.0.2.51", broker, mqtt.V311).up(connect("", "", false, 60, mqtt.V311)).down(ack(0))
	if fs := l2.h.Findings(); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestSubscriptions(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.60", broker, mqtt.V5)
	c.up(connect("dash-60", "dash", false, 60, mqtt.V5)).down(ack(0))
	c.up(subscribe(1, "#", "$SYS/#", "site/+/temp")).down(suback(1, 0, 0x87, 1))
	c.up(mqtt.Packet{Type: mqtt.TypeUnsubscribe, ID: 2, Filters: []mqtt.Filter{{Topic: "site/+/temp"}}}).down(simple(mqtt.TypeUnsubAck, 2))
	c.up(subscribe(3, "cmd/#"))
	o := l.open("192.0.2.61", broker, mqtt.V311)
	o.up(connect("old-61", "u", false, 60, mqtt.V311)).down(ack(0)).up(subscribe(1, "a/#", "b/#")).down(suback(1, 0x80, 0x80))
	o.up(pub("site/x/temp", 0, false, 0, "1"))
	fs := l.h.Findings()
	got := codes(fs)
	if !slices.Equal(got["wildcard-subscribe"], []string{"dash-60"}) || !slices.Equal(got["subscribe-refused"], []string{"dash-60", "old-61"}) {
		t.Fatalf("%v", got)
	}
	if w := find(t, fs, "wildcard-subscribe"); w.Detail != "subscribed to #" {
		t.Fatal(w.Detail)
	}
	d, _ := l.h.Session("s1")
	want := []Subscription{{"#", 1, "QoS 0"}, {"$SYS/#", 1, "not authorized"}, {"cmd/#", 1, "no answer"}}
	if !slices.Equal(d.Subscriptions, want) {
		t.Fatalf("%+v", d.Subscriptions)
	}
	d2, _ := l.h.Session("s2")
	if d2.Subscriptions[0].Granted != "refused" || d2.Events[3].Note != "refused, refused" {
		t.Fatalf("%+v", d2)
	}
	td, _ := l.h.Topic("site/x/temp")
	if len(td.Readers) != 1 || td.Readers[0].Key != "dash-60" || td.Readers[0].Label != "#" {
		t.Fatalf("%+v", td.Readers)
	}
}

func TestTakeover(t *testing.T) {
	l := newLab(t, Options{})
	first := l.open("192.0.2.70", broker, mqtt.V311)
	first.up(connect("valve-7", "valve", false, 60, mqtt.V311)).down(ack(0)).wait(time.Second)
	second := l.open("198.51.100.70", broker, mqtt.V311)
	second.up(connect("valve-7", "valve", false, 60, mqtt.V311)).down(ack(0)).wait(time.Second)
	first.close(false, packet.FIN)
	// Version 5 says so itself.
	a := l.open("192.0.2.71", broker, mqtt.V5)
	a.up(connect("pump-1", "pump", false, 60, mqtt.V5)).down(ack(0)).down(mqtt.Packet{Type: mqtt.TypeDisconnect, Code: mqtt.TakenOver})
	// Reconnecting from the same address is not a takeover.
	for range 2 {
		r := l.open("192.0.2.72", broker, mqtt.V311)
		r.up(connect("fan-2", "fan", false, 60, mqtt.V311)).down(ack(0))
	}
	fs := l.h.Findings()
	got := codes(fs)
	if !slices.Equal(got["session-takeover"], []string{"valve-7", "pump-1"}) {
		t.Fatalf("%v", got)
	}
	if f := find(t, fs, "session-takeover"); f.Detail != "was connected from 192.0.2.70, 198.51.100.70 at the same time" || f.Count != 1 {
		t.Fatalf("%+v", f)
	}
	ss := l.h.Sessions()
	if ss[2].Ended != "broker disconnected: session taken over" {
		t.Fatal(ss[2].Ended)
	}
	d, _ := l.h.Session("s3")
	if d.Events[2].Note != "session taken over" {
		t.Fatalf("%+v", d.Events)
	}
	cs := l.h.Clients()
	for _, c := range cs {
		if c.ID == "valve-7" && (len(c.Addrs) != 2 || c.Worst != Bad || !c.Local) {
			t.Fatalf("%+v", c)
		}
	}
}

const plant = `network 192.0.2.0/24
broker 192.0.2.10:1883 192.0.2.10:8883
writer cmd/# 192.0.2.20/32
writer site/# 192.0.2.0/24
retain site/+/+/status
`

func plantPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Load(strings.NewReader(plant), "plant.policy")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyFindings(t *testing.T) {
	l := newLab(t, Options{Policy: plantPolicy(t)})
	sensor(l, "192.0.2.21", "sensor-21")
	ctl := l.open("192.0.2.20", broker, mqtt.V311)
	ctl.up(connect("line-ctl", "ctl", false, 60, mqtt.V311)).down(ack(0)).up(pub("cmd/line1/start", 1, false, 1, "go")).down(simple(mqtt.TypePubAck, 1))
	// A sensor that writes a command, and sets a retained value where none belong.
	rogue := l.open("192.0.2.31", broker, mqtt.V311)
	rogue.up(connect("sensor-31", "sensor", false, 60, mqtt.V311)).down(ack(0))
	rogue.up(pub("cmd/line1/stop", 0, false, 0, "now"), pub("cmd/line1/speed", 0, true, 0, "0"), pub("site/hall1/sensor-31/temp", 0, true, 0, "99"))
	rogue.up(pub("site/hall1/sensor-31/temp", 0, true, 0, ""))
	// A client from outside, and one that uses a broker nobody listed.
	out := l.open("198.51.100.80", broker, mqtt.V311)
	out.up(connect("partner", "partner", false, 60, mqtt.V311)).down(ack(0)).up(pub("ext/feed", 0, false, 0, "1"))
	stray := l.open("192.0.2.33", "203.0.113.50:1883", mqtt.V311)
	stray.up(connect("cloud-33", "c", false, 60, mqtt.V311)).down(ack(0))
	l.open("192.0.2.34", "203.0.113.50:8883", mqtt.V311).raw(true, []byte{0x16, 3, 1})
	l.open("192.0.2.35", "192.0.2.10:8883", mqtt.V311).raw(true, []byte{0x16, 3, 1})
	fs := l.h.Findings()
	got := codes(fs)
	if !slices.Equal(got["unauthorized-publish"], []string{"sensor-31"}) || !slices.Equal(got["unexpected-retain"], []string{"cmd/line1/speed", "site/hall1/sensor-31/temp"}) ||
		!slices.Equal(got["outside-client"], []string{"partner"}) || !slices.Equal(got["unknown-broker"], []string{"203.0.113.50:1883", "203.0.113.50:8883"}) {
		t.Fatalf("%v", got)
	}
	u := find(t, fs, "unauthorized-publish")
	if u.Count != 2 || u.Detail != "published 2 messages on cmd/line1/speed, cmd/line1/stop, which cmd/# keeps for other addresses" || !slices.Equal(u.Hosts, []string{"192.0.2.31"}) {
		t.Fatalf("%+v", u)
	}
	if r := find(t, fs, "unexpected-retain"); r.Detail != "sensor-31 set a retained message 1 time" {
		t.Fatal(r.Detail)
	}
	td, _ := l.h.Topic("site/hall1/sensor-31/temp")
	if td.Retained != 1 || td.Cleared != 1 || td.Worst != Warn || len(td.Findings) != 1 {
		t.Fatalf("%+v", td)
	}
	if cd, _ := l.h.Topic("cmd/line1/stop"); cd.Worst != Bad || len(cd.Findings) != 1 || !slices.Equal(u.Topics, []string{"cmd/line1/speed", "cmd/line1/stop"}) {
		t.Fatalf("%+v %v", cd, u.Topics)
	}
	if r := find(t, fs, "unexpected-retain"); !slices.Equal(r.Hosts, []string{"192.0.2.31"}) {
		t.Fatal(r.Hosts)
	}
	ub := find(t, fs, "unknown-broker")
	if ub.Detail != "took 1 connection from 192.0.2.33" {
		t.Fatal(ub.Detail)
	}
	bs := l.h.Brokers()
	for _, b := range bs {
		if b.Addr == "203.0.113.50:1883" && (b.Known || b.Local || b.Worst != Warn) || b.Addr == broker && !b.Known {
			t.Fatalf("%+v", b)
		}
	}
	bd, _ := l.h.Broker(ap("203.0.113.50:8883"))
	if len(bd.Findings) != 1 || !bd.TLS {
		t.Fatalf("%+v", bd)
	}
	cd, _ := l.h.Client("sensor-31")
	if cd.Worst != Bad || len(cd.Findings) != 1 {
		t.Fatalf("%+v", cd)
	}
	if s := l.h.Summary(); !slices.Equal(s.Networks, []string{"192.0.2.0/24"}) || s.Bad != 1 || s.TLSSessions != 2 {
		t.Fatalf("%+v", s)
	}
}

func TestFloodAndSize(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.90", broker, mqtt.V311)
	c.up(connect("meter-90", "m", false, 60, mqtt.V311)).down(ack(0))
	var burst []mqtt.Packet
	for range policy.DefaultMaxRate + 10 {
		burst = append(burst, pub("site/meter/90/w", 0, false, 0, "1"))
	}
	c.up(burst...).wait(2 * time.Second).up(burst...)
	c.wait(2 * time.Second).up(pub("site/meter/90/dump", 0, false, 0, strings.Repeat("z", policy.DefaultMaxPayload+1)))
	fs := l.h.Findings()
	f := find(t, fs, "publish-flood")
	if f.Count != 2 || f.Subject != "meter-90" || f.Detail != "published 60 messages in one second, over the limit of 50, in 2 seconds" || !f.First.Equal(t0) {
		t.Fatalf("%+v", f)
	}
	o := find(t, fs, "oversized-payload")
	if o.Subject != "site/meter/90/dump" || o.Detail != "1 message carried more than 262144 bytes; the largest, 262145 bytes, came from meter-90" {
		t.Fatalf("%+v", o)
	}
	cd, _ := l.h.Client("meter-90")
	if cd.Peak != 60 {
		t.Fatal(cd.Peak)
	}
}

func TestQoSAndKeepAlive(t *testing.T) {
	l := newLab(t, Options{})
	// QoS 1 and 2 left open when the connection drops.
	c := l.open("192.0.2.100", broker, mqtt.V311)
	c.up(connect("arm-100", "arm", false, 20, mqtt.V311)).down(ack(0))
	c.up(pub("arm/100/pos", 1, false, 1, "a"), pub("arm/100/pos", 2, false, 2, "b"), pub("arm/100/pos", 2, false, 3, "c"))
	c.down(simple(mqtt.TypePubRec, 2), simple(mqtt.TypePubRec, 3)).up(simple(mqtt.TypePubRel, 2), simple(mqtt.TypePubRel, 3)).down(simple(mqtt.TypePubComp, 2))
	c.down(pub("arm/100/goal", 1, false, 9, "x"))
	c.wait(40*time.Second).close(false, packet.RST)
	// An old client with no keep alive, and a session still open at the end.
	o := l.open("192.0.2.101", broker, mqtt.V31)
	o.up(connect("legacy", "old", false, 0, mqtt.V31)).down(ack(0)).up(pub("legacy/x", 1, false, 4, "1"))
	o.wait(10 * time.Second).up(simple(mqtt.TypePingReq, 0))
	// A broker that refuses a QoS 2 message in version 5 ends the exchange.
	v := l.open("192.0.2.102", broker, mqtt.V5)
	v.up(connect("v5", "v", false, 30, mqtt.V5)).down(ack(0)).up(pub("v5/x", 2, false, 1, "1")).down(mqtt.Packet{Type: mqtt.TypePubRec, ID: 1, Code: 0x87})
	v.up(simple(mqtt.TypeDisconnect, 0))
	fs := l.h.Findings()
	got := codes(fs)
	if !slices.Equal(got["qos-unfinished"], []string{"arm-100", "legacy"}) || !slices.Equal(got["keepalive-missed"], []string{"arm-100"}) ||
		!slices.Equal(got["old-protocol"], []string{"legacy"}) || !slices.Equal(got["no-keepalive"], []string{"legacy"}) {
		t.Fatalf("%v", got)
	}
	if q := find(t, fs, "qos-unfinished"); q.Detail != "left 3 messages unacknowledged when 1 session ended" {
		t.Fatal(q.Detail)
	}
	if k := find(t, fs, "keepalive-missed"); k.Detail != "went silent for 40s with a keep alive of 20s before reset by broker" {
		t.Fatal(k.Detail)
	}
	d, _ := l.h.Session("s1")
	if d.Unfinished != 3 || d.Silence != 40 {
		t.Fatalf("%+v", d)
	}
}

func TestTopicAliases(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.110", broker, mqtt.V5)
	c.up(connect("v5-110", "v", false, 60, mqtt.V5)).down(ack(0))
	first := pub("site/v5/110/temp", 0, false, 0, "1")
	first.Alias = 3
	later := mqtt.Packet{Type: mqtt.TypePublish, Alias: 3, Payload: []byte("2")}
	unknown := mqtt.Packet{Type: mqtt.TypePublish, Alias: 9, Payload: []byte("3")}
	c.up(first, later, unknown)
	td, ok := l.h.Topic("site/v5/110/temp")
	if !ok || td.Published != 2 {
		t.Fatalf("%+v", td)
	}
	d, _ := l.h.Session("s1")
	if d.Events[3].Topic != "site/v5/110/temp" || d.Events[3].Note != "topic alias" || d.Events[4].Note != "unknown topic alias" || d.Published != 2 {
		t.Fatalf("%+v", d.Events)
	}
}

func TestMalformed(t *testing.T) {
	l := newLab(t, Options{})
	// A broken packet after a good start.
	c := l.open("192.0.2.120", broker, mqtt.V311)
	c.up(connect("fuzz", "f", false, 60, mqtt.V311)).down(ack(0)).raw(true, []byte{0x36, 0x03, 0, 1, 'a'})
	c.up(pub("a", 0, false, 0, "after"))
	// A second CONNECT, and a broker that speaks before the client.
	d := l.open("192.0.2.121", broker, mqtt.V311)
	d.up(connect("twice", "t", false, 60, mqtt.V311), connect("twice", "t", false, 60, mqtt.V311))
	e := l.open("192.0.2.122", broker, mqtt.V311)
	e.up(connect("early", "e", false, 60, mqtt.V311)).raw(false, mqtt.Marshal(connect("x", "", false, 1, mqtt.V311), mqtt.V311))
	// A CONNECT that names MQTT but is cut short.
	f := l.open("192.0.2.123", broker, mqtt.V311)
	f.raw(true, []byte{0x10, 0x0d, 0, 4, 'M', 'Q', 'T', 'T', 4, 1, 0, 60, 0, 0, 0})
	h := l.h
	fs := h.Findings()
	if got := codes(fs)["malformed"]; !slices.Equal(got, []string{"192.0.2.10", "192.0.2.120", "192.0.2.121", "192.0.2.123"}) {
		t.Fatalf("%v", got)
	}
	if m := find(t, fs, "malformed"); m.Detail != "sent 1 stream that could not be read as MQTT" {
		t.Fatal(m.Detail)
	}
	if _, ok := h.Topic("a"); ok {
		t.Fatal("read after a broken packet")
	}
	if s := h.Summary(); s.Malformed != 4 || s.Sessions != 3 {
		t.Fatalf("%+v", s)
	}
}

func TestLimits(t *testing.T) {
	l := newLab(t, Options{MaxConns: 3, MaxSessions: 2, MaxTopics: 2, MaxEvents: 3, MaxFindings: 1, MaxSeconds: 1})
	for i := range 4 {
		c := l.open("192.0.2.13"+string(rune('0'+i)), broker, mqtt.V311)
		c.up(connect("", "", false, 0, mqtt.V311)).down(ack(0))
		c.up(pub("t/"+string(rune('a'+i)), 0, false, 0, "1"), pub("t/"+string(rune('a'+i)), 0, false, 0, "2"))
		c.wait(2 * time.Second).up(pub("t/a", 0, false, 0, "3"))
	}
	h := l.h
	s := h.Summary()
	if s.Sessions != 2 || s.Topics != 2 || s.Dropped < 3 || s.Bad+s.Warn+s.Info != 1 {
		t.Fatalf("%+v", s)
	}
	d, _ := h.Session("s1")
	if len(d.Events) != 3 || d.Omitted != 2 {
		t.Fatalf("%+v", d)
	}
	td, _ := h.Topic("t/a")
	if td.Peak != 2 || td.Published != 4 {
		t.Fatalf("%+v", td)
	}
}

func TestLearn(t *testing.T) {
	l := newLab(t, Options{})
	sensor(l, "192.0.2.21", "sensor-21")
	sensor(l, "192.0.2.22", "sensor-22")
	ctl := l.open("192.0.2.20", broker, mqtt.V311)
	ctl.up(connect("line-ctl", "ctl", true, 60, mqtt.V311)).down(ack(0)).up(pub("cmd/line1/start", 0, false, 0, "go"))
	l.open("192.0.2.23", "192.0.2.10:8883", mqtt.V311).raw(true, []byte{0x16, 3, 1})
	l.open("192.0.2.24", "203.0.113.9:1883", mqtt.V311).up(connect("r", "r", false, 60, mqtt.V311)).down(ack(5))
	for i := range 11 {
		c := l.open("192.0.2."+itoa(140+i), broker, mqtt.V311)
		c.up(connect("", "", false, 60, mqtt.V311)).down(ack(0)).up(pub("meters/"+itoa(i)+"/kwh", 0, true, 0, "1"))
	}
	d := l.h.Learn()
	p := d.Policy
	var writers []string
	for _, w := range p.Writers {
		line := w.Filter
		for _, pr := range w.Prefixes {
			line += " " + pr.String()
		}
		writers = append(writers, line)
	}
	if !slices.Equal(writers, []string{"meters/# 192.0.2.0/24", "site/# 192.0.2.21/32 192.0.2.22/32"}) {
		t.Fatalf("%v", writers)
	}
	if !slices.Equal(p.Retain, []string{"meters/#", "site/#"}) || p.MaxRate != 10 || p.MaxPayload != 1024 {
		t.Fatalf("%+v", p)
	}
	if len(p.Brokers) != 2 || p.Brokers[0] != ap(broker) || p.Brokers[1] != ap("192.0.2.10:8883") || p.Anonymous != "" || p.PlaintextAuth != "" {
		t.Fatalf("%+v", p.Brokers)
	}
	var skipped []string
	for _, s := range d.Skipped {
		skipped = append(skipped, s.What)
	}
	if !slices.Equal(skipped, []string{"line-ctl", "cmd/#", "anonymous deny", "plaintext-auth deny"}) {
		t.Fatalf("%v", skipped)
	}
	if d.Skipped[0].Why != "password sent without TLS" {
		t.Fatal(d.Skipped[0].Why)
	}
	text := d.Text("plant.pcap")
	if !strings.HasPrefix(text, "# Drafted by hivemoth from plant.pcap.\n") || !strings.Contains(text, "#   cmd/#: only clients with findings wrote there\n") {
		t.Fatal(text)
	}
	back, err := policy.Load(strings.NewReader(text), "draft")
	if err != nil || len(back.Writers) != 2 {
		t.Fatal(err)
	}

	// A healthy capture drafts the strict lines too.
	l2 := newLab(t, Options{})
	sensor(l2, "192.0.2.21", "sensor-21")
	if d := l2.h.Learn(); d.Policy.Anonymous != "deny" || d.Policy.PlaintextAuth != "deny" || len(d.Skipped) != 0 || len(d.Policy.Retain) != 1 {
		t.Fatalf("%+v", d)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestHelpers(t *testing.T) {
	if p, text := preview([]byte("a\tb\n")); !text || p != "a\tb\n" {
		t.Fatal(p)
	}
	if p, text := preview([]byte{0, 1, 0xff}); text || p != "00 01 ff" {
		t.Fatal(p)
	}
	if plural(1, "message") != "1 message" || plural(2, "message") != "2 messages" {
		t.Fatal("plural")
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b and 1 more" || list([]string{"a"}, 2) != "a" {
		t.Fatal("list")
	}
	if grantName(-1, 4) != "no answer" || grantName(2, 4) != "QoS 2" || grantName(0x80, 4) != "refused" || grantName(0x97, 5) != "quota exceeded" {
		t.Fatal("grantName")
	}
	if Rank(Bad) != 3 || Rank(Warn) != 2 || Rank(Info) != 1 || Rank("") != 0 {
		t.Fatal("Rank")
	}
	if CheckFor("malformed").Level != Warn || CheckFor("nope").Code != "" {
		t.Fatal("CheckFor")
	}
	seen := map[string]bool{}
	for _, c := range Checks {
		if seen[c.Code] || c.Title == "" || c.Why == "" || c.Fix == "" || Rank(c.Level) == 0 {
			t.Fatalf("%+v", c)
		}
		seen[c.Code] = true
	}
	x := &session{acked: true, end: "closed", endBy: 0, connect: &mqtt.Connect{}, client: ap("192.0.2.1:5")}
	if x.ended() != "closed by client" || x.state() != "accepted" || clientKey(x) != "192.0.2.1" {
		t.Fatal(x.ended())
	}
	if !inDoc(netip.MustParseAddr("2001:db8::1")) || inDoc(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("inDoc")
	}
	l := newLab(t, Options{})
	l.open("2001:db8:5::7", "[2001:db8:5::10]:1883", mqtt.V311).up(connect("v6", "u", false, 60, mqtt.V311)).down(ack(0)).up(pub("a/b", 0, false, 0, "1"))
	l.open("10.0.0.5", "[2001:db8:5::10]:1883", mqtt.V311).up(connect("v4", "u", false, 60, mqtt.V311)).down(ack(0))
	if s := l.h.Summary(); !slices.Equal(s.Networks, []string{"10.0.0.0/24", "2001:db8:5::/64"}) {
		t.Fatalf("%v", s.Networks)
	}
	if d := l.h.Learn(); d.Policy.Writers[0].Prefixes[0].String() != "2001:db8:5::7/128" {
		t.Fatalf("%+v", d.Policy.Writers)
	}
	if w := widen([]netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("192.0.2.1")}); len(w) != 2 || w[0].Bits() != 64 {
		t.Fatal(w)
	}
}
