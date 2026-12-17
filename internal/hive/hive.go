// Package hive follows the MQTT in a capture: it reassembles every TCP
// connection that starts with a CONNECT, reads the control packets both
// ways, builds sessions, clients, brokers and a tree of topics, and
// raises findings.
package hive

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/hivemoth/internal/mqtt"
	"github.com/betulaydurmuss/hivemoth/internal/packet"
	"github.com/betulaydurmuss/hivemoth/internal/policy"
)

// Options tune the analysis. Zero values take the defaults.
type Options struct {
	Policy *policy.Policy
	// GuessMin refused logins from one address make password guessing.
	GuessMin int
	// Limits on what is kept.
	MaxConns, MaxSessions, MaxTopics, MaxFindings, MaxEvents int
	// MaxSeconds bounds how many seconds of rates are kept.
	MaxSeconds int
}

func (o Options) withDefaults() Options {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.GuessMin, 5)
	def(&o.MaxConns, 1<<16)
	def(&o.MaxSessions, 20000)
	def(&o.MaxTopics, 10000)
	def(&o.MaxFindings, 2048)
	def(&o.MaxEvents, 400)
	def(&o.MaxSeconds, 4*3600)
	return o
}

const (
	maxPending = 64
	// headNeed is enough of a large PUBLISH to read its topic.
	headNeed = 70 << 10
	// sniff is how much of a stream is looked at to tell MQTT.
	sniff = 12
)

type seg struct {
	seq  uint32
	data []byte
}

// dir is one direction of a connection.
type dir struct {
	next    uint32
	have    bool
	buf     []byte
	pending []seg
	skip    int
	lost    bool
	bytes   int
	packets int
}

// add puts a segment in place, feeding whatever now follows the stream,
// and reports whether the stream grew.
func (d *dir) add(seq uint32, b []byte) bool {
	if d.lost || len(b) == 0 {
		return false
	}
	if !d.have {
		d.next, d.have = seq, true
	}
	grew := d.place(seq, b)
	for moved := grew; moved; {
		moved = false
		for i := 0; i < len(d.pending); i++ {
			p := d.pending[i]
			if int32(p.seq-d.next) <= 0 { //nolint:gosec // sequence arithmetic wraps on purpose
				d.pending = slices.Delete(d.pending, i, i+1)
				i--
				if d.place(p.seq, p.data) {
					moved = true
				}
			}
		}
	}
	return grew
}

func (d *dir) place(seq uint32, b []byte) bool {
	off := int32(seq - d.next) //nolint:gosec // sequence arithmetic wraps on purpose
	switch {
	case off < 0 && int(-off) >= len(b):
		return false
	case off < 0:
		b = b[-off:]
	case off > 0:
		if len(d.pending) >= maxPending {
			// A gap that does not close: the rest cannot be read.
			d.lost, d.pending, d.buf = true, nil, nil
			return false
		}
		d.pending = append(d.pending, seg{seq, slices.Clone(b)})
		return false
	}
	d.next += uint32(len(b)) //nolint:gosec // segments are small
	if d.skip > 0 {
		n := min(d.skip, len(b))
		d.skip -= n
		b = b[n:]
	}
	d.buf = append(d.buf, b...)
	return true
}

// conn is one TCP connection.
type conn struct {
	ends   [2]netip.AddrPort
	dirs   [2]dir
	client int // index into ends, -1 while unknown
	first  time.Time
	last   time.Time
	// closer is the side that sent the first FIN or RST, -1 if none.
	closer  int
	reset   bool
	ended   time.Time
	decided bool
	notMQTT bool
	tls     bool
	sess    *session
}

// flow is a QoS 1 or 2 message waiting for its acknowledgement.
type flow struct {
	at    time.Time
	qos   uint8
	topic string
}

// session is an MQTT connection: one that started with a CONNECT.
type session struct {
	idx            int
	conn           *conn
	client, broker netip.AddrPort
	start, last    time.Time
	connect        *mqtt.Connect
	version        uint8
	acked          bool
	ackAt          time.Time
	code           uint8
	present        bool
	// end is how the session ended: "disconnect", "broker", "closed",
	// "reset" or "" while open.
	end     string
	endCode uint8
	endBy   int // 0 client, 1 broker
	endAt   time.Time
	// Counts by direction: 0 from the client, 1 from the broker.
	pubs    [2]int
	bytes   [2]int
	packets [2]int
	subs    []sub
	aliases [2]map[uint16]string
	flows   [2]map[uint16]*flow
	// unfinished counts flows left when the session ended.
	unfinished int
	pings      int
	clientLast time.Time
	silence    time.Duration
	events     []event
	dropped    int
}

// sub is one filter a client asked for and what the broker granted.
type sub struct {
	filter mqtt.Filter
	id     uint16
	// granted is the SUBACK code, -1 until it comes.
	granted int
}

type event struct {
	at   time.Time
	from int
	p    mqtt.Packet
	note string
}

// pubKey is who published: a client and its address.
type pubKey struct {
	client string
	addr   netip.Addr
}

// sample is one message kept to show a topic's payloads.
type sample struct {
	at     time.Time
	from   string
	size   int
	qos    uint8
	retain bool
	data   []byte
}

const (
	maxSamples   = 8
	samplePrefix = 160
)

// topic is everything published on one topic name.
type topic struct {
	name      string
	pubs      int
	delivered int
	bytes     int
	qos       [3]int
	retained  int
	cleared   int
	minSize   int
	maxSize   int
	oversize  int
	biggest   pubKey
	first     time.Time
	last      time.Time
	by        map[pubKey]int
	retainBy  map[pubKey]int
	secs      map[int64]int
	samples   []sample
}

// Hive follows the MQTT of a capture. It is not safe for concurrent use.
type Hive struct {
	opts   Options
	limits policy.Limits
	conns  map[[2]netip.AddrPort]*conn
	sess   []*session
	topics map[string]*topic
	start  time.Time
	end    time.Time
	frames int
	bytes  int
	mqtt   int
	// tlsConns are connections to MQTT-over-TLS ports.
	tlsConns []*conn
	// Rates by second.
	pubSecs, delSecs, conSecs, refSecs map[int64]int
	// clientSecs are publishes a second by client.
	clientSecs map[string]map[int64]int
	// malformed counts unreadable streams by sending address.
	malformed map[netip.Addr]int
	malAt     map[netip.Addr][2]time.Time
	dropped   int
}

// New returns an empty analysis.
func New(opt Options) *Hive {
	opt = opt.withDefaults()
	return &Hive{
		opts:       opt,
		limits:     opt.Policy.Limits(),
		conns:      map[[2]netip.AddrPort]*conn{},
		topics:     map[string]*topic{},
		pubSecs:    map[int64]int{},
		delSecs:    map[int64]int{},
		conSecs:    map[int64]int{},
		refSecs:    map[int64]int{},
		clientSecs: map[string]map[int64]int{},
		malformed:  map[netip.Addr]int{},
		malAt:      map[netip.Addr][2]time.Time{},
	}
}

func key(a, b netip.AddrPort) [2]netip.AddrPort {
	if a.Compare(b) > 0 {
		a, b = b, a
	}
	return [2]netip.AddrPort{a, b}
}

func (h *Hive) tlsPort(p uint16) bool { return slices.Contains(h.limits.TLSPorts, p) }

// Add reads one TCP segment.
func (h *Hive) Add(p packet.Packet, ts time.Time) {
	if h.start.IsZero() || ts.Before(h.start) {
		h.start = ts
	}
	if ts.After(h.end) {
		h.end = ts
	}
	h.frames++
	src := netip.AddrPortFrom(p.Src.Unmap(), p.SrcPort)
	dst := netip.AddrPortFrom(p.Dst.Unmap(), p.DstPort)
	k := key(src, dst)
	c := h.conns[k]
	syn := p.Flags.Has(packet.SYN) && !p.Flags.Has(packet.ACK)
	if c != nil && syn && (c.sess != nil || c.tls || c.dirs[0].bytes+c.dirs[1].bytes > 0) {
		// The four-tuple is used again for a new connection.
		c = nil
	}
	if c == nil {
		if len(h.conns) >= h.opts.MaxConns {
			h.dropped++
			return
		}
		c = &conn{ends: k, client: -1, closer: -1, first: ts}
		h.conns[k] = c
	}
	c.last = ts
	i := 0
	if src != c.ends[0] {
		i = 1
	}
	d := &c.dirs[i]
	d.packets++
	d.bytes += p.Len
	switch {
	case syn:
		c.client = i
		d.next, d.have = p.Seq+1, true
		if h.tlsPort(dst.Port()) && !c.tls {
			c.tls, c.decided = true, true
			h.tlsConns = append(h.tlsConns, c)
		}
	case p.Flags.Has(packet.SYN | packet.ACK):
		d.next, d.have = p.Seq+1, true
		if c.client < 0 {
			c.client = 1 - i
		}
	}
	if p.Flags.Has(packet.RST) || p.Flags.Has(packet.FIN) {
		if c.closer < 0 {
			c.closer, c.ended = i, ts
		}
		c.reset = c.reset || p.Flags.Has(packet.RST)
	}
	if x := c.sess; x != nil {
		x.last = ts
		h.mqtt++
		h.bytes += p.Len
	}
	if c.notMQTT || c.tls || len(p.Payload) == 0 {
		h.closed(c)
		return
	}
	if d.add(p.Seq, p.Payload) {
		h.read(c, i, ts)
	}
	h.closed(c)
}

// closed ends the session of a connection that has been closed.
func (h *Hive) closed(c *conn) {
	x := c.sess
	if x == nil || x.end != "" || c.closer < 0 {
		return
	}
	x.end, x.endAt = "closed", c.ended
	if c.reset {
		x.end = "reset"
	}
	x.endBy = 0
	if c.closer != c.client {
		x.endBy = 1
	}
	h.finish(x)
}

// read parses what a direction holds.
func (h *Hive) read(c *conn, i int, ts time.Time) {
	d := &c.dirs[i]
	if !c.decided {
		if i != c.client && c.client >= 0 || len(d.buf) < sniff {
			if len(d.buf) > 4096 {
				c.notMQTT = true
				c.dirs = [2]dir{}
			}
			return
		}
		if !mqtt.Start(d.buf) {
			c.notMQTT = true
			c.dirs = [2]dir{}
			return
		}
		c.decided, c.client = true, i
	}
	var version uint8
	if c.sess != nil {
		version = c.sess.version
	}
	for !d.lost && len(d.buf) > 0 {
		n, err := mqtt.Len(d.buf)
		if errors.Is(err, mqtt.ErrShort) {
			break
		}
		var p mqtt.Packet
		switch {
		case err != nil:
		case n > mqtt.MaxPacket:
			if len(d.buf) < min(n, headNeed) {
				return
			}
			p, err = mqtt.Head(d.buf, version)
			if err == nil {
				d.skip = n - len(d.buf)
				d.buf = nil
			}
		default:
			if len(d.buf) < n {
				return
			}
			p, _, err = mqtt.Parse(d.buf, version)
			if err == nil {
				d.buf = d.buf[n:]
			}
		}
		if err != nil {
			h.bad(c, i, ts)
			return
		}
		if !h.packet(c, i, p, ts) {
			return
		}
		if c.sess != nil {
			version = c.sess.version
		}
	}
	if len(d.buf) == 0 {
		d.buf = nil
	} else if cap(d.buf) > 4*len(d.buf)+4096 {
		d.buf = slices.Clone(d.buf)
	}
}

// bad stops reading a connection that broke the protocol.
func (h *Hive) bad(c *conn, i int, ts time.Time) {
	a := c.ends[i].Addr()
	h.malformed[a]++
	at := h.malAt[a]
	if at[0].IsZero() {
		at[0] = ts
	}
	at[1] = ts
	h.malAt[a] = at
	c.dirs[0].lost, c.dirs[1].lost = true, true
	c.dirs[0].buf, c.dirs[1].buf = nil, nil
	if c.sess == nil {
		c.notMQTT = true
	}
}

func (h *Hive) second(ts time.Time, m map[int64]int) {
	s := ts.Unix()
	if _, ok := m[s]; ok || len(m) < h.opts.MaxSeconds {
		m[s]++
	}
}

// packet takes one control packet into its session. It reports false
// when the connection is not read any further.
func (h *Hive) packet(c *conn, i int, p mqtt.Packet, ts time.Time) bool {
	from := 0
	if i != c.client {
		from = 1
	}
	x := c.sess
	if x == nil {
		if from != 0 || p.Type != mqtt.TypeConnect {
			h.bad(c, i, ts)
			return false
		}
		if len(h.sess) >= h.opts.MaxSessions {
			h.dropped++
			c.notMQTT = true
			c.dirs = [2]dir{}
			return false
		}
		x = &session{
			idx: len(h.sess) + 1, conn: c, client: c.ends[c.client], broker: c.ends[1-c.client],
			start: c.first, last: ts, connect: p.Connect, version: p.Connect.Level, endBy: -1,
			aliases: [2]map[uint16]string{{}, {}}, flows: [2]map[uint16]*flow{{}, {}},
		}
		c.sess = x
		h.sess = append(h.sess, x)
		h.mqtt += c.dirs[0].packets + c.dirs[1].packets
		h.bytes += c.dirs[0].bytes + c.dirs[1].bytes
		h.second(ts, h.conSecs)
	} else if p.Type == mqtt.TypeConnect {
		h.bad(c, i, ts)
		return false
	}
	x.packets[from]++
	x.bytes[from] += p.Size
	if from == 0 {
		if !x.clientLast.IsZero() && ts.Sub(x.clientLast) > x.silence {
			x.silence = ts.Sub(x.clientLast)
		}
		x.clientLast = ts
	}
	note := ""
	switch p.Type {
	case mqtt.TypeConnAck:
		if !x.acked {
			x.acked, x.ackAt, x.code, x.present = true, ts, p.Code, p.SessionPresent
			if p.Code != 0 {
				h.second(ts, h.refSecs)
			}
		}
		note = mqtt.CodeName(p.Code, x.version)
	case mqtt.TypePublish:
		note = h.publish(x, from, &p, ts)
	case mqtt.TypePubAck, mqtt.TypePubComp:
		delete(x.flows[1-from], p.ID)
	case mqtt.TypePubRec:
		if f := x.flows[1-from][p.ID]; f != nil && x.version == mqtt.V5 && p.Code >= 0x80 {
			delete(x.flows[1-from], p.ID)
		}
	case mqtt.TypeSubscribe:
		for _, f := range p.Filters {
			x.subs = append(x.subs, sub{filter: f, id: p.ID, granted: -1})
		}
	case mqtt.TypeSubAck:
		n := 0
		for j := range x.subs {
			if x.subs[j].id == p.ID && x.subs[j].granted < 0 && n < len(p.Codes) {
				x.subs[j].granted = int(p.Codes[n])
				n++
			}
		}
	case mqtt.TypeUnsubscribe:
		x.subs = slices.DeleteFunc(x.subs, func(s sub) bool {
			return slices.ContainsFunc(p.Filters, func(f mqtt.Filter) bool { return f.Topic == s.filter.Topic })
		})
	case mqtt.TypePingReq:
		x.pings++
	case mqtt.TypeDisconnect:
		if x.end == "" {
			x.end, x.endAt, x.endBy, x.endCode = "disconnect", ts, from, p.Code
			if from == 1 {
				x.end = "broker"
			}
			h.finish(x)
		}
		if x.version == mqtt.V5 {
			note = mqtt.CodeName(p.Code, x.version)
		}
	}
	if len(x.events) < h.opts.MaxEvents {
		e := p
		e.Payload = nil
		x.events = append(x.events, event{at: ts, from: from, p: e, note: note})
	} else {
		x.dropped++
	}
	return true
}

// publish counts one PUBLISH and returns a note for the timeline.
func (h *Hive) publish(x *session, from int, p *mqtt.Packet, ts time.Time) string {
	name := p.Topic
	if p.Alias != 0 {
		if name != "" {
			x.aliases[from][p.Alias] = name
		} else {
			name = x.aliases[from][p.Alias]
		}
	}
	note := ""
	if name == "" {
		return "unknown topic alias"
	}
	if p.Topic == "" {
		p.Topic = name
		note = "topic alias"
	}
	if p.QoS > 0 {
		x.flows[from][p.ID] = &flow{at: ts, qos: p.QoS, topic: name}
	}
	x.pubs[from]++
	t := h.topics[name]
	if t == nil {
		if len(h.topics) >= h.opts.MaxTopics {
			h.dropped++
			return note
		}
		t = &topic{name: name, first: ts, minSize: p.PayloadSize, by: map[pubKey]int{}, retainBy: map[pubKey]int{}, secs: map[int64]int{}}
		h.topics[name] = t
	}
	t.last = ts
	if from == 1 {
		t.delivered++
		h.second(ts, h.delSecs)
		return note
	}
	who := clientKey(x)
	k := pubKey{who, x.client.Addr()}
	t.pubs++
	t.bytes += p.PayloadSize
	t.qos[p.QoS]++
	t.by[k]++
	t.minSize = min(t.minSize, p.PayloadSize)
	if p.PayloadSize > t.maxSize {
		t.maxSize, t.biggest = p.PayloadSize, k
	}
	if p.PayloadSize > h.limits.MaxPayload {
		t.oversize++
	}
	if p.Retain {
		if p.PayloadSize == 0 {
			t.cleared++
		} else {
			t.retained++
			t.retainBy[k]++
		}
	}
	h.second(ts, t.secs)
	h.second(ts, h.pubSecs)
	cs := h.clientSecs[who]
	if cs == nil {
		cs = map[int64]int{}
		h.clientSecs[who] = cs
	}
	h.second(ts, cs)
	t.samples = append(t.samples, sample{at: ts, from: who, size: p.PayloadSize, qos: p.QoS, retain: p.Retain, data: slices.Clone(p.Payload[:min(len(p.Payload), samplePrefix)])})
	if len(t.samples) > maxSamples {
		t.samples = slices.Delete(t.samples, 0, 1)
	}
	return note
}

// finish counts what was left open when a session ended.
func (h *Hive) finish(x *session) {
	x.unfinished = len(x.flows[0]) + len(x.flows[1])
	x.flows = [2]map[uint16]*flow{{}, {}}
	if x.endBy == 0 || x.end == "disconnect" {
		return
	}
	if !x.clientLast.IsZero() && x.endAt.Sub(x.clientLast) > x.silence {
		x.silence = x.endAt.Sub(x.clientLast)
	}
}

// clientKey names the client of a session: its identifier, or its address
// when it sent an empty one.
func clientKey(x *session) string {
	if x.connect.ClientID != "" {
		return x.connect.ClientID
	}
	return x.client.Addr().String()
}
