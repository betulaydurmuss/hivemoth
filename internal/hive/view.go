package hive

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/betulaydurmuss/hivemoth/internal/mqtt"
)

// Finding is one problem, about one subject.
type Finding struct {
	Code    string   `json:"code"`
	Level   string   `json:"level"`
	Title   string   `json:"title"`
	Kind    string   `json:"kind"`
	Subject string   `json:"subject"`
	Detail  string   `json:"detail"`
	Hosts   []string `json:"hosts"`
	// Topics names the topics a finding about a client is about, when it
	// is about some.
	Topics []string  `json:"topics,omitempty"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
}

// Summary is the capture in numbers.
type Summary struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Duration float64   `json:"duration"`
	// Frames counts TCP segments, MQTTFrames those of MQTT sessions.
	Frames      int            `json:"frames"`
	MQTTFrames  int            `json:"mqttFrames"`
	Bytes       int            `json:"bytes"`
	Sessions    int            `json:"sessions"`
	Accepted    int            `json:"accepted"`
	Refused     int            `json:"refused"`
	TLSSessions int            `json:"tlsSessions"`
	Clients     int            `json:"clients"`
	Brokers     int            `json:"brokers"`
	Topics      int            `json:"topics"`
	Published   int            `json:"published"`
	Delivered   int            `json:"delivered"`
	Retained    int            `json:"retained"`
	Versions    map[string]int `json:"versions"`
	Malformed   int            `json:"malformed"`
	Dropped     int            `json:"dropped"`
	Networks    []string       `json:"networks"`
	Bad         int            `json:"bad"`
	Warn        int            `json:"warn"`
	Info        int            `json:"info"`
}

// Session is one MQTT connection.
type Session struct {
	ID        string    `json:"id"`
	Client    string    `json:"client"`
	Addr      string    `json:"addr"`
	Broker    string    `json:"broker"`
	Username  string    `json:"username,omitempty"`
	Version   string    `json:"version"`
	Clean     bool      `json:"clean"`
	KeepAlive int       `json:"keepAlive"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Duration  float64   `json:"duration"`
	// State is "accepted", "refused" or "no answer"; Reason says why a
	// refused session was refused.
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	Ended     string `json:"ended"`
	Published int    `json:"published"`
	Delivered int    `json:"delivered"`
	Filters   int    `json:"filters"`
	Up        int    `json:"up"`
	Down      int    `json:"down"`
	Worst     string `json:"worst"`
}

// Subscription is one filter a session asked for.
type Subscription struct {
	Filter  string `json:"filter"`
	QoS     int    `json:"qos"`
	Granted string `json:"granted"`
}

// Event is one control packet of a session.
type Event struct {
	At     time.Time `json:"at"`
	From   string    `json:"from"`
	Type   string    `json:"type"`
	Topic  string    `json:"topic,omitempty"`
	QoS    int       `json:"qos,omitempty"`
	Retain bool      `json:"retain,omitempty"`
	ID     int       `json:"id,omitempty"`
	Size   int       `json:"size"`
	Note   string    `json:"note,omitempty"`
}

// SessionDetail is one session in full.
type SessionDetail struct {
	Session
	ClientID      string         `json:"clientId"`
	Will          string         `json:"will,omitempty"`
	Password      bool           `json:"password"`
	Present       bool           `json:"sessionPresent"`
	Setup         float64        `json:"setup"`
	Pings         int            `json:"pings"`
	Silence       float64        `json:"silence"`
	Unfinished    int            `json:"unfinished"`
	Subscriptions []Subscription `json:"subscriptions"`
	Events        []Event        `json:"events"`
	Omitted       int            `json:"omitted"`
	Findings      []Finding      `json:"findings"`
}

// Topic is everything published on one topic name.
type Topic struct {
	Name      string    `json:"name"`
	Published int       `json:"published"`
	Delivered int       `json:"delivered"`
	Bytes     int       `json:"bytes"`
	QoS       [3]int    `json:"qos"`
	Retained  int       `json:"retained"`
	Cleared   int       `json:"cleared"`
	Writers   []string  `json:"writers"`
	Readers   []string  `json:"readers"`
	MinSize   int       `json:"minSize"`
	MaxSize   int       `json:"maxSize"`
	AvgSize   int       `json:"avgSize"`
	Rate      float64   `json:"rate"`
	Peak      int       `json:"peak"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Worst     string    `json:"worst"`
}

// Use is how often one thing used another.
type Use struct {
	Key   string    `json:"key"`
	Label string    `json:"label,omitempty"`
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Sample is one recent message of a topic.
type Sample struct {
	At      time.Time `json:"at"`
	From    string    `json:"from"`
	Size    int       `json:"size"`
	QoS     int       `json:"qos"`
	Retain  bool      `json:"retain"`
	Preview string    `json:"preview"`
	Text    bool      `json:"text"`
}

// Series is a count every Step seconds from Start.
type Series struct {
	Start  time.Time `json:"start"`
	Step   float64   `json:"step"`
	Counts []int     `json:"counts"`
}

// TopicDetail is one topic in full.
type TopicDetail struct {
	Topic
	Series   Series    `json:"series"`
	Writers  []Use     `json:"writerUses"`
	Readers  []Use     `json:"readerUses"`
	Samples  []Sample  `json:"samples"`
	Findings []Finding `json:"findings"`
}

// Client is one client identifier, or the address of clients that sent
// an empty one.
type Client struct {
	ID        string    `json:"id"`
	Addrs     []string  `json:"addrs"`
	Local     bool      `json:"local"`
	Usernames []string  `json:"usernames"`
	Versions  []string  `json:"versions"`
	Sessions  int       `json:"sessions"`
	Refused   int       `json:"refused"`
	Published int       `json:"published"`
	Delivered int       `json:"delivered"`
	Topics    int       `json:"topics"`
	Filters   []string  `json:"filters"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Worst     string    `json:"worst"`
}

// ClientDetail is one client in full.
type ClientDetail struct {
	Client
	Wrote    []Use     `json:"wrote"`
	Series   Series    `json:"series"`
	Peak     int       `json:"peak"`
	Recent   []Session `json:"recent"`
	Findings []Finding `json:"findings"`
}

// Broker is an address and port clients spoke MQTT to.
type Broker struct {
	Addr        string    `json:"addr"`
	Local       bool      `json:"local"`
	Known       bool      `json:"known"`
	TLS         bool      `json:"tls"`
	Sessions    int       `json:"sessions"`
	TLSSessions int       `json:"tlsSessions"`
	Refused     int       `json:"refused"`
	Clients     int       `json:"clients"`
	Versions    []string  `json:"versions"`
	Published   int       `json:"published"`
	Delivered   int       `json:"delivered"`
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	Worst       string    `json:"worst"`
}

// BrokerDetail is one broker in full.
type BrokerDetail struct {
	Broker
	Clients  []Use     `json:"clientUses"`
	Recent   []Session `json:"recent"`
	Findings []Finding `json:"findings"`
}

// Activity is the capture over time.
type Activity struct {
	Start     time.Time `json:"start"`
	Step      float64   `json:"step"`
	Published []int     `json:"published"`
	Delivered []int     `json:"delivered"`
	Connects  []int     `json:"connects"`
	Refused   []int     `json:"refused"`
}

const maxRecent = 200

func (x *session) id() string { return "s" + strconv.Itoa(x.idx) }

func (x *session) state() string {
	switch {
	case !x.acked:
		return "no answer"
	case x.code != 0:
		return "refused"
	}
	return "accepted"
}

func (x *session) ended() string {
	switch x.end {
	case "":
		return "open"
	case "disconnect":
		return "client disconnected"
	case "broker":
		return "broker disconnected: " + mqtt.CodeName(x.endCode, x.version)
	}
	who := "client"
	if x.endBy == 1 {
		who = "broker"
	}
	if x.end == "reset" {
		return "reset by " + who
	}
	return "closed by " + who
}

func (x *session) endTime() time.Time {
	if !x.endAt.IsZero() {
		return x.endAt
	}
	return x.last
}

func (h *Hive) networks() []netip.Prefix {
	if p := h.opts.Policy; p != nil && len(p.Networks) > 0 {
		return p.Networks
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, x := range h.sess {
		for _, a := range []netip.Addr{x.client.Addr(), x.broker.Addr()} {
			if !a.IsPrivate() && !inDoc(a) {
				continue
			}
			bits := 24
			if a.Is6() {
				bits = 64
			}
			pr, _ := a.Prefix(bits)
			if !seen[pr] {
				seen[pr] = true
				out = append(out, pr)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

var docNets = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}

// inDoc reports whether a is a documentation address. Without a policy
// they count as local only when in 192.0.2.0/24 or 2001:db8::/32, the
// blocks the demo uses for its own network.
func inDoc(a netip.Addr) bool {
	return docNets[0].Contains(a) || docNets[3].Contains(a)
}

func local(nets []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Summary returns the capture in numbers.
func (h *Hive) Summary() Summary {
	s := Summary{Start: h.start, End: h.end, Frames: h.frames, MQTTFrames: h.mqtt, Bytes: h.bytes,
		Sessions: len(h.sess), TLSSessions: len(h.tlsConns), Topics: len(h.topics), Versions: map[string]int{}, Dropped: h.dropped,
		Networks: []string{}}
	if !h.start.IsZero() {
		s.Duration = h.end.Sub(h.start).Seconds()
	}
	clients, brokers := map[string]bool{}, map[netip.AddrPort]bool{}
	for _, x := range h.sess {
		switch x.state() {
		case "accepted":
			s.Accepted++
		case "refused":
			s.Refused++
		}
		clients[clientKey(x)] = true
		brokers[x.broker] = true
		s.Versions[mqtt.VersionName(x.version)]++
	}
	for _, c := range h.tlsConns {
		brokers[c.ends[1-max(c.client, 0)]] = true
	}
	s.Clients, s.Brokers = len(clients), len(brokers)
	for _, t := range h.topics {
		s.Published += t.pubs
		s.Delivered += t.delivered
		s.Retained += t.retained
	}
	for _, n := range h.malformed {
		s.Malformed += n
	}
	for _, p := range h.networks() {
		s.Networks = append(s.Networks, p.String())
	}
	for _, f := range h.derive() {
		switch f.Level {
		case Bad:
			s.Bad++
		case Warn:
			s.Warn++
		case Info:
			s.Info++
		}
	}
	return s
}

func worstOf(fs []Finding, kind string) map[string]string {
	w := map[string]string{}
	for _, f := range fs {
		if f.Kind == kind && Rank(f.Level) > Rank(w[f.Subject]) {
			w[f.Subject] = f.Level
		}
		if kind == KindTopic {
			for _, t := range f.Topics {
				if Rank(f.Level) > Rank(w[t]) {
					w[t] = f.Level
				}
			}
		}
	}
	return w
}

// sessionWorst is the worst finding about a session's client, its
// address or its broker.
func sessionWorst(fs []Finding) func(x *session) string {
	c, a, b := worstOf(fs, KindClient), worstOf(fs, KindHost), worstOf(fs, KindBroker)
	return func(x *session) string {
		w := c[clientKey(x)]
		for _, l := range []string{a[x.client.Addr().String()], b[x.broker.String()]} {
			if Rank(l) > Rank(w) {
				w = l
			}
		}
		return w
	}
}

func (h *Hive) session(x *session, worst func(*session) string) Session {
	v := Session{ID: x.id(), Client: clientKey(x), Addr: x.client.Addr().String(), Broker: x.broker.String(),
		Username: x.connect.Username, Version: mqtt.VersionName(x.version), Clean: x.connect.Clean, KeepAlive: int(x.connect.KeepAlive),
		Start: x.start, End: x.endTime(), State: x.state(), Ended: x.ended(),
		Published: x.pubs[0], Delivered: x.pubs[1], Filters: len(x.subs), Up: x.bytes[0], Down: x.bytes[1], Worst: worst(x)}
	v.Duration = v.End.Sub(v.Start).Seconds()
	if v.State == "refused" {
		v.Reason = mqtt.CodeName(x.code, x.version)
	}
	return v
}

func (h *Hive) sessionViews(xs []*session, fs []Finding) []Session {
	worst := sessionWorst(fs)
	out := make([]Session, 0, len(xs))
	for _, x := range xs {
		out = append(out, h.session(x, worst))
	}
	return out
}

// Sessions returns every session in the order they started.
func (h *Hive) Sessions() []Session { return h.sessionViews(h.sess, h.derive()) }

func (h *Hive) find(id string) *session {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "s"))
	if err != nil || !strings.HasPrefix(id, "s") || n < 1 || n > len(h.sess) {
		return nil
	}
	return h.sess[n-1]
}

func grantName(code int, version uint8) string {
	switch {
	case code < 0:
		return "no answer"
	case code < 3:
		return "QoS " + strconv.Itoa(code)
	case version == mqtt.V5:
		return mqtt.CodeName(uint8(code), version) //nolint:gosec // SUBACK codes are bytes
	}
	return "refused"
}

// Session returns one session in full.
func (h *Hive) Session(id string) (SessionDetail, bool) {
	x := h.find(id)
	if x == nil {
		return SessionDetail{}, false
	}
	fs := h.derive()
	d := SessionDetail{Session: h.session(x, sessionWorst(fs)), ClientID: x.connect.ClientID, Password: x.connect.HasPassword,
		Present: x.present, Pings: x.pings, Silence: x.silence.Seconds(), Unfinished: h.unfinished(x),
		Subscriptions: []Subscription{}, Events: []Event{}, Omitted: x.dropped, Findings: []Finding{}}
	if x.connect.Will {
		d.Will = fmt.Sprintf("%s (QoS %d", x.connect.WillTopic, x.connect.WillQoS)
		if x.connect.WillRetain {
			d.Will += ", retained"
		}
		d.Will += ")"
	}
	if x.acked {
		d.Setup = x.ackAt.Sub(x.start).Seconds()
	}
	for _, s := range x.subs {
		d.Subscriptions = append(d.Subscriptions, Subscription{s.filter.Topic, int(s.filter.QoS), grantName(s.granted, x.version)})
	}
	for _, e := range x.events {
		from := "client"
		if e.from == 1 {
			from = "broker"
		}
		ev := Event{At: e.at, From: from, Type: mqtt.TypeName(e.p.Type), Topic: e.p.Topic, ID: int(e.p.ID), Size: e.p.Size, Note: e.note}
		switch e.p.Type {
		case mqtt.TypePublish:
			ev.QoS, ev.Retain = int(e.p.QoS), e.p.Retain
		case mqtt.TypeConnect:
			c := e.p.Connect
			ev.Note = fmt.Sprintf("client id %q, keep alive %ds", c.ClientID, c.KeepAlive)
			if c.HasUsername {
				ev.Note += ", user " + c.Username
			}
			if c.HasPassword {
				ev.Note += ", password"
			}
		case mqtt.TypeSubscribe, mqtt.TypeUnsubscribe:
			var fs []string
			for _, f := range e.p.Filters {
				fs = append(fs, f.Topic)
			}
			ev.Topic = strings.Join(fs, " ")
		case mqtt.TypeSubAck:
			var gs []string
			for _, c := range e.p.Codes {
				gs = append(gs, grantName(int(c), x.version))
			}
			ev.Note = strings.Join(gs, ", ")
		}
		d.Events = append(d.Events, ev)
	}
	for _, f := range fs {
		if f.Kind == KindClient && f.Subject == clientKey(x) || f.Kind == KindHost && f.Subject == x.client.Addr().String() ||
			f.Kind == KindBroker && f.Subject == x.broker.String() {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// unfinished counts the flows a session left: those left when it ended,
// or, for an open session, those older than five seconds at the end of
// the capture.
func (h *Hive) unfinished(x *session) int {
	n := x.unfinished
	for _, m := range x.flows {
		for _, f := range m {
			if h.end.Sub(f.at) > 5*time.Second {
				n++
			}
		}
	}
	return n
}

func group(xs []*session, key func(*session) string) ([]string, map[string][]*session) {
	var order []string
	m := map[string][]*session{}
	for _, x := range xs {
		k := key(x)
		if _, ok := m[k]; !ok {
			order = append(order, k)
		}
		m[k] = append(m[k], x)
	}
	return order, m
}

func distinct(xs []*session, key func(*session) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if k := key(x); k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func span(xs []*session) (time.Time, time.Time) {
	first, last := xs[0].start, xs[0].endTime()
	for _, x := range xs[1:] {
		if x.start.Before(first) {
			first = x.start
		}
		if x.endTime().After(last) {
			last = x.endTime()
		}
	}
	return first, last
}

func uses(xs []*session, key func(*session) string) []Use {
	order, m := group(xs, key)
	out := make([]Use, 0, len(order))
	for _, k := range order {
		first, last := span(m[k])
		out = append(out, Use{Key: k, Count: len(m[k]), First: first, Last: last})
	}
	slices.SortStableFunc(out, func(a, b Use) int { return cmp.Compare(b.Count, a.Count) })
	return out
}

func recent(xs []*session) []*session {
	if len(xs) > maxRecent {
		return xs[len(xs)-maxRecent:]
	}
	return xs
}

func clientAddr(x *session) string { return x.client.Addr().String() }
func brokerAddr(x *session) string { return x.broker.String() }

// readers returns the clients with an accepted subscription that matches
// a topic, and the filter each matched with.
func (h *Hive) readers(name string) []Use {
	seen := map[string]int{}
	var out []Use
	for _, x := range h.sess {
		for _, s := range x.subs {
			if s.granted >= 0x80 || !mqtt.Match(s.filter.Topic, name) {
				continue
			}
			k := clientKey(x)
			if i, ok := seen[k]; ok {
				out[i].Count++
				out[i].Last = x.endTime()
				continue
			}
			seen[k] = len(out)
			out = append(out, Use{Key: k, Label: s.filter.Topic, Count: 1, First: x.start, Last: x.endTime()})
		}
	}
	return out
}

func writerUses(t *topic) []Use {
	m := map[string]int{}
	for k, n := range t.by {
		m[k.client] += n
	}
	out := make([]Use, 0, len(m))
	for k, n := range m {
		out = append(out, Use{Key: k, Count: n})
	}
	slices.SortFunc(out, func(a, b Use) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
	return out
}

func peak(m map[int64]int) int {
	p := 0
	for _, n := range m {
		p = max(p, n)
	}
	return p
}

func (h *Hive) topic(t *topic, worst map[string]string) Topic {
	v := Topic{Name: t.name, Published: t.pubs, Delivered: t.delivered, Bytes: t.bytes, QoS: t.qos, Retained: t.retained, Cleared: t.cleared,
		Writers: []string{}, Readers: []string{}, MinSize: t.minSize, MaxSize: t.maxSize, Peak: peak(t.secs), First: t.first, Last: t.last, Worst: worst[t.name]}
	if t.pubs > 0 {
		v.AvgSize = t.bytes / t.pubs
	} else {
		v.MinSize = 0
	}
	if d := h.end.Sub(h.start).Minutes(); d > 0 {
		v.Rate = float64(t.pubs) / d
	}
	for _, u := range writerUses(t) {
		v.Writers = append(v.Writers, u.Key)
	}
	for _, u := range h.readers(t.name) {
		v.Readers = append(v.Readers, u.Key)
	}
	return v
}

// Topics returns every topic, by name.
func (h *Hive) Topics() []Topic {
	worst := worstOf(h.derive(), KindTopic)
	out := make([]Topic, 0, len(h.topics))
	for _, t := range h.topics {
		out = append(out, h.topic(t, worst))
	}
	slices.SortFunc(out, func(a, b Topic) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// series turns counts by second into at most 600 buckets over the capture.
func (h *Hive) series(m map[int64]int) Series {
	s := Series{Start: h.start, Step: 1, Counts: []int{}}
	if h.start.IsZero() {
		return s
	}
	total := h.end.Sub(h.start).Seconds() + 1
	for total/s.Step > 600 {
		s.Step *= 2
	}
	s.Counts = make([]int, int(total/s.Step)+1)
	base := h.start.Unix()
	for sec, n := range m {
		i := int(float64(sec-base) / s.Step)
		if i >= 0 && i < len(s.Counts) {
			s.Counts[i] += n
		}
	}
	return s
}

func preview(b []byte) (string, bool) {
	if utf8.Valid(b) && !strings.ContainsFunc(string(b), func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' && r != '\r' }) {
		return string(b), true
	}
	var sb strings.Builder
	for i, c := range b[:min(len(b), 48)] {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", c)
	}
	return sb.String(), false
}

// Topic returns one topic in full.
func (h *Hive) Topic(name string) (TopicDetail, bool) {
	t := h.topics[name]
	if t == nil {
		return TopicDetail{}, false
	}
	fs := h.derive()
	d := TopicDetail{Topic: h.topic(t, worstOf(fs, KindTopic)), Series: h.series(t.secs), Writers: writerUses(t), Readers: h.readers(name),
		Samples: []Sample{}, Findings: []Finding{}}
	if d.Readers == nil {
		d.Readers = []Use{}
	}
	for i := len(t.samples) - 1; i >= 0; i-- {
		s := t.samples[i]
		p, text := preview(s.data)
		d.Samples = append(d.Samples, Sample{At: s.at, From: s.from, Size: s.size, QoS: int(s.qos), Retain: s.retain, Preview: p, Text: text})
	}
	for _, f := range fs {
		if f.Kind == KindTopic && f.Subject == name || slices.Contains(f.Topics, name) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

func sortedSet(xs []string) []string {
	out := slices.Clone(xs)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		return []string{}
	}
	return out
}

func (h *Hive) client(k string, g []*session, nets []netip.Prefix, worst func(string, []string) string) Client {
	first, last := span(g)
	c := Client{ID: k, Addrs: distinct(g, clientAddr), First: first, Last: last, Sessions: len(g)}
	var users, vers, filters []string
	for _, x := range g {
		if x.connect.HasUsername {
			users = append(users, x.connect.Username)
		}
		vers = append(vers, mqtt.VersionName(x.version))
		if x.state() == "refused" {
			c.Refused++
		}
		c.Published += x.pubs[0]
		c.Delivered += x.pubs[1]
		for _, s := range x.subs {
			filters = append(filters, s.filter.Topic)
		}
		c.Local = c.Local || local(nets, x.client.Addr())
	}
	c.Usernames, c.Versions, c.Filters = sortedSet(users), sortedSet(vers), sortedSet(filters)
	for _, t := range h.topics {
		for pk := range t.by {
			if pk.client == k {
				c.Topics++
				break
			}
		}
	}
	c.Worst = worst(k, c.Addrs)
	return c
}

// clientWorst is the worst finding about a client or its addresses.
func clientWorst(fs []Finding) func(k string, addrs []string) string {
	c, a := worstOf(fs, KindClient), worstOf(fs, KindHost)
	return func(k string, addrs []string) string {
		w := c[k]
		for _, ad := range addrs {
			if Rank(a[ad]) > Rank(w) {
				w = a[ad]
			}
		}
		return w
	}
}

// Clients returns every client, busiest first.
func (h *Hive) Clients() []Client {
	order, m := group(h.sess, clientKey)
	nets := h.networks()
	worst := clientWorst(h.derive())
	out := make([]Client, 0, len(order))
	for _, k := range order {
		out = append(out, h.client(k, m[k], nets, worst))
	}
	slices.SortStableFunc(out, func(a, b Client) int {
		if c := cmp.Compare(b.Published+b.Delivered, a.Published+a.Delivered); c != 0 {
			return c
		}
		return cmp.Compare(b.Sessions, a.Sessions)
	})
	return out
}

// Client returns one client in full.
func (h *Hive) Client(k string) (ClientDetail, bool) {
	var g []*session
	for _, x := range h.sess {
		if clientKey(x) == k {
			g = append(g, x)
		}
	}
	if len(g) == 0 {
		return ClientDetail{}, false
	}
	fs := h.derive()
	c := h.client(k, g, h.networks(), clientWorst(fs))
	d := ClientDetail{Client: c, Wrote: []Use{}, Series: h.series(h.clientSecs[k]), Peak: peak(h.clientSecs[k]),
		Recent: h.sessionViews(recent(g), fs), Findings: []Finding{}}
	for _, t := range h.topics {
		n := 0
		for pk, c := range t.by {
			if pk.client == k {
				n += c
			}
		}
		if n > 0 {
			d.Wrote = append(d.Wrote, Use{Key: t.name, Count: n, First: t.first, Last: t.last})
		}
	}
	slices.SortFunc(d.Wrote, func(a, b Use) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
	for _, f := range fs {
		if f.Kind == KindClient && f.Subject == k || f.Kind == KindHost && slices.Contains(c.Addrs, f.Subject) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

func (h *Hive) broker(k string, g []*session, tlsN int, nets []netip.Prefix, worst map[string]string) Broker {
	ap := netip.MustParseAddrPort(k)
	b := Broker{Addr: k, Local: local(nets, ap.Addr()), Known: h.opts.Policy.KnownBroker(ap), TLS: h.tlsPort(ap.Port()),
		Sessions: len(g), TLSSessions: tlsN, Versions: []string{}, Worst: worst[k]}
	if len(g) > 0 {
		b.First, b.Last = span(g)
		b.Clients = len(distinct(g, clientKey))
		var vers []string
		for _, x := range g {
			if x.state() == "refused" {
				b.Refused++
			}
			b.Published += x.pubs[0]
			b.Delivered += x.pubs[1]
			vers = append(vers, mqtt.VersionName(x.version))
		}
		b.Versions = sortedSet(vers)
	}
	for _, c := range h.tlsConns {
		if c.ends[1-max(c.client, 0)].String() != k {
			continue
		}
		if b.First.IsZero() || c.first.Before(b.First) {
			b.First = c.first
		}
		if c.last.After(b.Last) {
			b.Last = c.last
		}
	}
	return b
}

func (h *Hive) brokerGroups() ([]string, map[string][]*session, map[string]int) {
	order, m := group(h.sess, brokerAddr)
	tlsN := map[string]int{}
	for _, c := range h.tlsConns {
		k := c.ends[1-max(c.client, 0)].String()
		if _, ok := m[k]; !ok && tlsN[k] == 0 {
			order = append(order, k)
		}
		tlsN[k]++
	}
	return order, m, tlsN
}

// Brokers returns every broker, busiest first.
func (h *Hive) Brokers() []Broker {
	order, m, tlsN := h.brokerGroups()
	nets := h.networks()
	worst := worstOf(h.derive(), KindBroker)
	out := make([]Broker, 0, len(order))
	for _, k := range order {
		out = append(out, h.broker(k, m[k], tlsN[k], nets, worst))
	}
	slices.SortStableFunc(out, func(a, b Broker) int {
		return cmp.Compare(b.Sessions+b.TLSSessions, a.Sessions+a.TLSSessions)
	})
	return out
}

// Broker returns one broker in full.
func (h *Hive) Broker(a netip.AddrPort) (BrokerDetail, bool) {
	k := netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String()
	_, m, tlsN := h.brokerGroups()
	g := m[k]
	if len(g) == 0 && tlsN[k] == 0 {
		return BrokerDetail{}, false
	}
	fs := h.derive()
	d := BrokerDetail{Broker: h.broker(k, g, tlsN[k], h.networks(), worstOf(fs, KindBroker)), Clients: []Use{},
		Recent: h.sessionViews(recent(g), fs), Findings: []Finding{}}
	if len(g) > 0 {
		d.Clients = uses(g, clientKey)
	}
	for _, f := range fs {
		if f.Kind == KindBroker && f.Subject == k {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// Activity returns publishes, deliveries, connects and refusals over time.
func (h *Hive) Activity() Activity {
	p := h.series(h.pubSecs)
	return Activity{Start: p.Start, Step: p.Step, Published: p.Counts, Delivered: h.series(h.delSecs).Counts,
		Connects: h.series(h.conSecs).Counts, Refused: h.series(h.refSecs).Counts}
}

// Findings returns every finding, worst first.
func (h *Hive) Findings() []Finding { return h.derive() }

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" and %d more", len(xs)-n)
}

// derive raises the findings.
func (h *Hive) derive() []Finding {
	var out []Finding
	add := func(code, kind, subject, detail string, hosts []string, n int, first, last time.Time) {
		if len(out) >= h.opts.MaxFindings {
			return
		}
		c := CheckFor(code)
		if hosts == nil {
			hosts = []string{}
		}
		out = append(out, Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Detail: detail,
			Hosts: hosts, Count: n, First: first, Last: last})
	}
	pol := h.opts.Policy

	// Clients.
	corder, byClient := group(h.sess, clientKey)
	for _, k := range corder {
		g := byClient[k]
		var anon, plain, old, noKA, wild, refusedSub, lost, unfin, outside []*session
		var wildF, refusedF []string
		unfinished := 0
		for _, x := range g {
			c := x.connect
			if x.state() == "accepted" && !c.HasUsername && !h.limits.AllowAnonymous {
				anon = append(anon, x)
			}
			if c.HasPassword && x.state() == "accepted" && !h.limits.AllowPlaintextAuth {
				plain = append(plain, x)
			}
			if x.version == mqtt.V31 {
				old = append(old, x)
			}
			if c.KeepAlive == 0 {
				noKA = append(noKA, x)
			}
			w, r := false, false
			for _, s := range x.subs {
				if mqtt.Wildcard(s.filter.Topic) && s.granted < 0x80 {
					wildF, w = append(wildF, s.filter.Topic), true
				}
				if s.granted >= 0x80 {
					refusedF, r = append(refusedF, s.filter.Topic), true
				}
			}
			if w {
				wild = append(wild, x)
			}
			if r {
				refusedSub = append(refusedSub, x)
			}
			if ka := time.Duration(c.KeepAlive) * time.Second; ka > 0 && x.end != "disconnect" && x.silence > ka*3/2 && x.end != "" {
				lost = append(lost, x)
			}
			if n := h.unfinished(x); n > 0 {
				unfin = append(unfin, x)
				unfinished += n
			}
			if pol != nil && len(pol.Networks) > 0 && x.state() == "accepted" && !pol.Local(x.client.Addr()) && pol.Local(x.broker.Addr()) {
				outside = append(outside, x)
			}
		}
		f := func(code string, xs []*session, detail string) {
			if len(xs) == 0 {
				return
			}
			first, last := span(xs)
			add(code, KindClient, k, detail, distinct(xs, clientAddr), len(xs), first, last)
		}
		f("plaintext-credentials", plain, fmt.Sprintf("sent the password of %s in the clear to %s in %s",
			list(distinct(plain, func(x *session) string { return x.connect.Username }), 3), list(distinct(plain, brokerAddr), 3), plural(len(plain), "session")))
		f("anonymous-session", anon, fmt.Sprintf("was let in without a user name by %s in %s", list(distinct(anon, brokerAddr), 3), plural(len(anon), "session")))
		f("wildcard-subscribe", wild, fmt.Sprintf("subscribed to %s", list(sortedSet(wildF), 3)))
		f("outside-client", outside, fmt.Sprintf("connected from %s, outside the networks, to %s", list(distinct(outside, clientAddr), 3), list(distinct(outside, brokerAddr), 3)))
		if len(unfin) > 0 {
			f("qos-unfinished", unfin, fmt.Sprintf("left %s unacknowledged when %s ended", plural(unfinished, "message"), plural(len(unfin), "session")))
		}
		if len(lost) > 0 {
			longest := slices.MaxFunc(lost, func(a, b *session) int { return cmp.Compare(a.silence, b.silence) })
			f("keepalive-missed", lost, fmt.Sprintf("went silent for %.0fs with a keep alive of %ds before %s", longest.silence.Seconds(), longest.connect.KeepAlive, longest.ended()))
		}
		f("subscribe-refused", refusedSub, fmt.Sprintf("was refused %s", list(sortedSet(refusedF), 3)))
		f("old-protocol", old, fmt.Sprintf("spoke MQTT 3.1 in %s", plural(len(old), "session")))
		f("no-keepalive", noKA, fmt.Sprintf("asked for no keep alive in %s", plural(len(noKA), "session")))

		// Two places at once.
		var taken []*session
		for i, a := range g {
			for _, b := range g[i+1:] {
				if a.state() == "accepted" && b.state() == "accepted" && a.client.Addr() != b.client.Addr() &&
					b.start.Before(a.endTime()) && !slices.Contains(taken, b) {
					taken = append(taken, b)
				}
			}
			if a.end == "broker" && a.endCode == mqtt.TakenOver && !slices.Contains(taken, a) {
				taken = append(taken, a)
			}
		}
		if len(taken) > 0 {
			f("session-takeover", taken, fmt.Sprintf("was connected from %s at the same time", list(distinct(g, clientAddr), 3)))
		}

		// Floods.
		if secs := h.clientSecs[k]; len(secs) > 0 {
			var worst int64
			n := 0
			for s, c := range secs {
				if c > n || c == n && s < worst {
					worst, n = s, c
				}
			}
			if n > h.limits.MaxRate {
				over := 0
				for _, c := range secs {
					if c > h.limits.MaxRate {
						over++
					}
				}
				at := time.Unix(worst, 0).UTC()
				add("publish-flood", KindClient, k, fmt.Sprintf("published %d messages in one second, over the limit of %d, in %s", n, h.limits.MaxRate, plural(over, "second")),
					distinct(g, clientAddr), over, at, at.Add(time.Second))
			}
		}
	}

	// Writers and retained messages, by topic and client.
	names := make([]string, 0, len(h.topics))
	for n := range h.topics {
		names = append(names, n)
	}
	slices.Sort(names)
	type wrong struct {
		topics, filters []string
		n               int
		addrs           []string
		first, last     time.Time
	}
	bad := map[string]*wrong{}
	var badOrder []string
	for _, name := range names {
		t := h.topics[name]
		if pol != nil {
			for pk, n := range t.by {
				ok, filters := pol.MayWrite(name, pk.addr)
				if ok {
					continue
				}
				w := bad[pk.client]
				if w == nil {
					w = &wrong{first: t.first, last: t.last}
					bad[pk.client] = w
					badOrder = append(badOrder, pk.client)
				}
				w.topics = append(w.topics, name)
				w.filters = append(w.filters, filters...)
				w.addrs = append(w.addrs, pk.addr.String())
				w.n += n
				if t.first.Before(w.first) {
					w.first = t.first
				}
				if t.last.After(w.last) {
					w.last = t.last
				}
			}
		}
		if t.retained > 0 && !pol.MayRetain(name) {
			var who, addrs []string
			for pk := range t.retainBy {
				who = append(who, pk.client)
				addrs = append(addrs, pk.addr.String())
			}
			add("unexpected-retain", KindTopic, name, fmt.Sprintf("%s set a retained message %s", list(sortedSet(who), 3), plural(t.retained, "time")),
				sortedSet(addrs), t.retained, t.first, t.last)
		}
		if t.oversize > 0 {
			add("oversized-payload", KindTopic, name, fmt.Sprintf("%s carried more than %d bytes; the largest, %d bytes, came from %s",
				plural(t.oversize, "message"), h.limits.MaxPayload, t.maxSize, t.biggest.client), []string{t.biggest.addr.String()}, t.oversize, t.first, t.last)
		}
	}
	slices.Sort(badOrder)
	for _, k := range badOrder {
		w := bad[k]
		add("unauthorized-publish", KindClient, k, fmt.Sprintf("published %s on %s, which %s keeps for other addresses",
			plural(w.n, "message"), list(sortedSet(w.topics), 3), list(sortedSet(w.filters), 2)), sortedSet(w.addrs), w.n, w.first, w.last)
		if n := len(out); n > 0 && out[n-1].Code == "unauthorized-publish" && out[n-1].Subject == k {
			out[n-1].Topics = sortedSet(w.topics)
		}
	}

	// Hosts: refused logins and unreadable streams.
	horder, byHost := group(h.sess, clientAddr)
	for _, a := range horder {
		var refused []*session
		for _, x := range byHost[a] {
			if x.state() == "refused" {
				refused = append(refused, x)
			}
		}
		if len(refused) == 0 {
			continue
		}
		first, last := span(refused)
		users := distinct(refused, func(x *session) string { return x.connect.Username })
		reasons := distinct(refused, func(x *session) string { return mqtt.CodeName(x.code, x.version) })
		code := "auth-refused"
		if len(refused) >= h.opts.GuessMin {
			code = "password-guessing"
		}
		detail := fmt.Sprintf("was refused %s by %s (%s)", plural(len(refused), "time"), list(distinct(refused, brokerAddr), 2), list(reasons, 2))
		if len(users) > 0 {
			detail += fmt.Sprintf(" trying %s", plural(len(users), "user name"))
			if len(users) <= 3 {
				detail += ": " + strings.Join(users, ", ")
			}
		}
		add(code, KindHost, a, detail, distinct(refused, clientKey), len(refused), first, last)
	}
	var mal []netip.Addr
	for a := range h.malformed {
		mal = append(mal, a)
	}
	slices.SortFunc(mal, netip.Addr.Compare)
	for _, a := range mal {
		at := h.malAt[a]
		add("malformed", KindHost, a.String(), fmt.Sprintf("sent %s that could not be read as MQTT", plural(h.malformed[a], "stream")),
			nil, h.malformed[a], at[0], at[1])
	}

	// Brokers.
	if pol != nil && len(pol.Brokers) > 0 {
		order, m, tlsN := h.brokerGroups()
		for _, k := range order {
			ap := netip.MustParseAddrPort(k)
			if pol.KnownBroker(ap) {
				continue
			}
			g := m[k]
			var first, last time.Time
			var clients []string
			if len(g) > 0 {
				first, last = span(g)
				clients = distinct(g, clientAddr)
			}
			for _, c := range h.tlsConns {
				if c.ends[1-max(c.client, 0)] == ap {
					if first.IsZero() || c.first.Before(first) {
						first = c.first
					}
					if c.last.After(last) {
						last = c.last
					}
					if a := c.ends[max(c.client, 0)].Addr().String(); !slices.Contains(clients, a) {
						clients = append(clients, a)
					}
				}
			}
			add("unknown-broker", KindBroker, k, fmt.Sprintf("took %s from %s", plural(len(g)+tlsN[k], "connection"), list(clients, 3)),
				clients, len(g)+tlsN[k], first, last)
		}
	}

	order := map[string]int{}
	for i, c := range Checks {
		order[c.Code] = i
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		if c := cmp.Compare(Rank(b.Level), Rank(a.Level)); c != 0 {
			return c
		}
		if c := cmp.Compare(order[a.Code], order[b.Code]); c != 0 {
			return c
		}
		return a.First.Compare(b.First)
	})
	if out == nil {
		out = []Finding{}
	}
	return out
}
