// Package demo writes a made-up capture for trying hivemoth without one
// of one's own: ten minutes of a small plant's MQTT, seen at the broker.
// Six sensors in hall 1 report temperature and humidity in the clear;
// six in hall 2 use TLS. A line controller sets the speed of line 1, an
// operations dashboard and a historian read along. Along the way: an HMI
// panel logs in with a password in the clear, an outside address guesses
// passwords, a label printer keeps an old one, a test client gets in
// without a user name, someone outside takes over the session of a hall 1
// sensor, a maintenance laptop publishes a retained stop command, a vendor
// connects from outside, a gateway talks to a cloud broker nobody listed,
// a vibration sensor floods, a camera sends snapshots far too large, a
// robot arm leaves a QoS 2 exchange open, a door controller goes silent,
// an old PLC speaks MQTT 3.1 without keep alive and something sends
// garbage to the MQTT port. The policy is what the plant means to allow.
// Every address is from the documentation ranges (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24).
package demo

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/hivemoth/internal/mqtt"
	"github.com/betulaydurmuss/hivemoth/internal/packet"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 600 * time.Second

// Frame is one Ethernet frame of the demo capture.
type Frame struct {
	At   time.Duration
	Data []byte
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func host(n int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(n)}) } //nolint:gosec // host numbers are small

// The brokers and the hosts with a part in the story.
var (
	plain   = ap("192.0.2.10:1883")
	secure  = ap("192.0.2.10:8883")
	cloud   = ap("203.0.113.50:1883")
	ctlHost = host(20)
	dash    = host(25)
	histor  = host(26)
	hmi     = host(30)
	printer = host(33)
	tester  = host(34)
	gateway = host(36)
	vib     = host(37)
	camera  = host(38)
	arm     = host(39)
	door    = host(40)
	junk    = host(41)
	plc     = host(42)
	maint   = host(44)
	guesser = netip.MustParseAddr("198.51.100.66")
	twin    = netip.MustParseAddr("198.51.100.70")
	vendor  = netip.MustParseAddr("198.51.100.80")
)

// Policy is what the demo plant means to allow.
const Policy = `# The plant: one broker, plain and TLS.
network 192.0.2.0/24
broker 192.0.2.10:1883 192.0.2.10:8883

# Only the line controller sets machines; devices write under site/.
writer cmd/# 192.0.2.20/32
writer site/# 192.0.2.0/24
retain site/+/+/status

anonymous deny
plaintext-auth deny
max-rate 40
max-payload 128KiB
`

// msg is one TCP segment before its sequence numbers are known.
type msg struct {
	at    float64
	c     *conn
	up    bool
	flags packet.Flags
	data  []byte
}

type gen struct {
	rng   *rand.Rand
	msgs  []msg
	ports map[netip.Addr]uint16
	subs  []*conn
}

// conn is one TCP connection of the demo.
type conn struct {
	g      *gen
	c, b   netip.AddrPort
	cs, bs uint32
	v      uint8
	// filters are what the connection subscribed to, from when.
	filters []string
	from    float64
}

func (g *gen) open(at float64, client netip.Addr, brk netip.AddrPort, v uint8) *conn {
	g.ports[client]++
	c := &conn{g: g, c: netip.AddrPortFrom(client, 40000+g.ports[client]), b: brk, cs: 1000 + uint32(g.rng.IntN(1<<20)), bs: 7000000 + uint32(g.rng.IntN(1<<20)), v: v} //nolint:gosec // small
	g.msgs = append(g.msgs, msg{at: at, c: c, up: true, flags: packet.SYN}, msg{at: at + 0.0004, c: c, flags: packet.SYN | packet.ACK})
	return c
}

// send queues bytes one way. Every segment of them has the same time, so
// that nothing else sent on the connection lands in between.
func (c *conn) send(at float64, up bool, b []byte) {
	for len(b) > 0 {
		k := min(1400, len(b))
		c.g.msgs = append(c.g.msgs, msg{at: at, c: c, up: up, flags: packet.PSH | packet.ACK, data: b[:k]})
		b = b[k:]
	}
}

func (c *conn) marshal(ps []mqtt.Packet) []byte {
	var b []byte
	for _, p := range ps {
		b = append(b, mqtt.Marshal(p, c.v)...)
	}
	return b
}

func (c *conn) upP(at float64, ps ...mqtt.Packet)   { c.send(at, true, c.marshal(ps)) }
func (c *conn) downP(at float64, ps ...mqtt.Packet) { c.send(at, false, c.marshal(ps)) }

func (c *conn) close(at float64, up bool, f packet.Flags) {
	c.g.msgs = append(c.g.msgs, msg{at: at, c: c, up: up, flags: f | packet.ACK})
}

// login connects and returns the broker's answer.
func (g *gen) login(at float64, client netip.Addr, brk netip.AddrPort, v uint8, id, user string, password bool, keepAlive uint16, code uint8) *conn {
	c := g.open(at, client, brk, v)
	proto := "MQTT"
	if v == mqtt.V31 {
		proto = "MQIsdp"
	}
	c.upP(at+0.001, mqtt.Packet{Type: mqtt.TypeConnect, Connect: &mqtt.Connect{Protocol: proto, Level: v, Clean: true, KeepAlive: keepAlive, ClientID: id,
		HasUsername: user != "", Username: user, HasPassword: password, Password: "demo-not-a-secret"}})
	c.downP(at+0.004, mqtt.Packet{Type: mqtt.TypeConnAck, Code: code})
	return c
}

func (c *conn) subscribe(at float64, id uint16, filters []string, granted []uint8) {
	p := mqtt.Packet{Type: mqtt.TypeSubscribe, ID: id}
	for _, f := range filters {
		p.Filters = append(p.Filters, mqtt.Filter{Topic: f, QoS: 0})
	}
	c.upP(at, p)
	c.downP(at+0.002, mqtt.Packet{Type: mqtt.TypeSubAck, ID: id, Codes: granted})
	for i, f := range filters {
		if granted[i] < 0x80 {
			c.filters = append(c.filters, f)
		}
	}
	c.from = at
	c.g.subs = append(c.g.subs, c)
}

// publish sends a message to the plain broker and delivers it to every
// subscriber whose filters match.
func (c *conn) publish(at float64, p mqtt.Packet) {
	c.upP(at, p)
	if p.QoS == 1 {
		c.downP(at+0.002, mqtt.Packet{Type: mqtt.TypePubAck, ID: p.ID})
	}
	if c.b != plain {
		return
	}
	for _, s := range c.g.subs {
		if s == c || at < s.from || !slices.ContainsFunc(s.filters, func(f string) bool { return mqtt.Match(f, p.Topic) }) {
			continue
		}
		d := mqtt.Packet{Type: mqtt.TypePublish, Topic: p.Topic, Payload: p.Payload}
		s.downP(at+0.003, d)
	}
}

func pub(topic string, qos uint8, retain bool, id uint16, payload string) mqtt.Packet {
	return mqtt.Packet{Type: mqtt.TypePublish, Topic: topic, QoS: qos, Retain: retain, ID: id, Payload: []byte(payload)}
}

func simple(t uint8, id uint16) mqtt.Packet { return mqtt.Packet{Type: t, ID: id} }

// Frames returns the demo capture, in time order.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(11, 7)), ports: map[netip.Addr]uint16{}} //nolint:gosec // a demo, not a secret
	g.readers()
	g.watchers()
	g.hall1()
	g.hall2()
	g.controller()
	return g.frames()
}

// frames gives every message its sequence numbers in time order.
func (g *gen) frames() []Frame {
	slices.SortStableFunc(g.msgs, func(a, b msg) int { return cmp.Compare(a.at, b.at) })
	out := make([]Frame, 0, len(g.msgs))
	for _, m := range g.msgs {
		c := m.c
		s := packet.Segment{Src: c.c, Dst: c.b, Seq: c.cs, Ack: c.bs, Flags: m.flags, Payload: m.data}
		if !m.up {
			s = packet.Segment{Src: c.b, Dst: c.c, Seq: c.bs, Ack: c.cs, Flags: m.flags, Payload: m.data}
		}
		if m.flags.Has(packet.SYN) && !m.flags.Has(packet.ACK) {
			s.Ack = 0
		}
		n := uint32(len(m.data)) //nolint:gosec // segments are small
		if m.flags.Has(packet.SYN) || m.flags.Has(packet.FIN) {
			n++
		}
		if m.up {
			c.cs += n
		} else {
			c.bs += n
		}
		out = append(out, Frame{At: time.Duration(m.at * float64(time.Second)), Data: packet.Ethernet(s)})
	}
	return out
}

// readers are the line controller, the dashboard and the historian. They
// connect first so that they see what the sensors send.
func (g *gen) readers() {
	ctl := g.login(1, ctlHost, plain, mqtt.V5, "line-ctl", "ctl", false, 60, 0)
	ctl.subscribe(1.1, 1, []string{"site/+/+/temp"}, []uint8{0})
	d := g.login(1.5, dash, plain, mqtt.V5, "dash-ops", "dash", false, 60, 0)
	d.subscribe(1.6, 1, []string{"site/#", "$SYS/#"}, []uint8{0, 0x87})
	h := g.login(2, histor, plain, mqtt.V311, "historian", "historian", false, 60, 0)
	h.subscribe(2.1, 1, []string{"#"}, []uint8{0})
	for _, c := range []*conn{ctl, d, h} {
		for at := c.from + 60; at < 600; at += 60 {
			c.upP(at, simple(mqtt.TypePingReq, 0))
			c.downP(at+0.002, simple(mqtt.TypePingResp, 0))
		}
	}
}

// watchers are the subscribers with a problem: an HMI panel that logs
// in with a password in the clear and a vendor from outside.
func (g *gen) watchers() {
	// An HMI panel that sends its password in the clear.
	hm := g.login(12, hmi, plain, mqtt.V311, "hmi-panel-1", "hmi", true, 60, 0)
	hm.subscribe(12.1, 1, []string{"site/hall1/+/temp"}, []uint8{0})

	// A vendor from outside.
	v := g.login(150, vendor, plain, mqtt.V5, "vendor-remote", "vendor", false, 60, 0)
	v.subscribe(150.1, 1, []string{"site/hall1/+/status"}, []uint8{0})
	v.upP(240, simple(mqtt.TypeDisconnect, 0))
	v.close(240.01, true, packet.FIN)
}

// sensor plays one hall 1 sensor from a time to another, and returns its
// connection.
func (g *gen) sensor(n int, addr netip.Addr, from, to float64) *conn {
	id := fmt.Sprintf("sensor-hall1-%02d", n)
	c := g.login(from, addr, plain, mqtt.V311, id, "sensor", false, 60, 0)
	c.subscribe(from+0.01, 1, []string{"site/hall1/" + id + "/cmd"}, []uint8{0})
	c.publish(from+0.02, pub("site/hall1/"+id+"/status", 1, true, 2, "online"))
	base := 20.5 + float64(n)*0.3
	for at := from + 10 + float64(n)*0.7; at < to; at += 10 {
		c.publish(at, pub("site/hall1/"+id+"/temp", 0, false, 0, fmt.Sprintf(`{"c":%.1f}`, base+g.rng.Float64()-0.5)))
		if int(at)%30 < 10 {
			c.publish(at+0.05, pub("site/hall1/"+id+"/rh", 0, false, 0, fmt.Sprintf(`{"rh":%d}`, 40+g.rng.IntN(8))))
		}
	}
	return c
}

// hall1 is six sensors that report in the clear.
func (g *gen) hall1() {
	for n := 1; n <= 6; n++ {
		to := 600.0
		if n == 3 {
			to = 300
		}
		c := g.sensor(n, host(100+n), 3+float64(n)*0.4, to)
		if n == 3 {
			// The broker drops the real sensor when the twin connects,
			// and the sensor comes back.
			c.close(300.2, false, packet.FIN)
			g.sensor(3, host(103), 306, 600)
		}
	}
}

// hall2 is six sensors that use TLS: hivemoth counts them, nothing more.
func (g *gen) hall2() {
	for n := 7; n <= 12; n++ {
		c := g.open(4+float64(n)*0.3, host(100+n), secure, mqtt.V311)
		c.send(4.01+float64(n)*0.3, true, append([]byte{0x16, 0x03, 0x01, 0x00, 0xc8}, make([]byte, 200)...))
		c.send(4.03+float64(n)*0.3, false, append([]byte{0x16, 0x03, 0x03, 0x04, 0x00}, make([]byte, 1024)...))
		for at := 15 + float64(n)*0.7; at < 600; at += 10 {
			c.send(at, true, append([]byte{0x17, 0x03, 0x03, 0x00, 0x30}, make([]byte, 48)...))
		}
	}
}

// controller sets the speed of line 1 every half minute, with a topic
// alias after the first time.
func (g *gen) controller() {
	c := &conn{}
	for _, s := range g.subs {
		if s.c.Addr() == ctlHost {
			c = s
		}
	}
	for i, at := 0, 30.0; at < 600; i, at = i+1, at+30 {
		p := pub("cmd/line1/speed", 1, false, uint16(10+i), fmt.Sprintf(`{"rpm":%d}`, 1200+40*(i%5))) //nolint:gosec // small
		p.Alias = 1
		if i > 0 {
			p.Topic = ""
		}
		c.upP(at, p)
		c.downP(at+0.002, simple(mqtt.TypePubAck, p.ID))
		if i > 0 {
			p.Topic = "cmd/line1/speed"
		}
		for _, s := range g.subs {
			if s != c && slices.ContainsFunc(s.filters, func(f string) bool { return mqtt.Match(f, "cmd/line1/speed") }) {
				s.downP(at+0.003, mqtt.Packet{Type: mqtt.TypePublish, Topic: "cmd/line1/speed", Payload: p.Payload})
			}
		}
	}
}
