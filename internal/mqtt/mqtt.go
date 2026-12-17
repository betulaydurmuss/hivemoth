// Package mqtt reads and writes MQTT control packets as they appear in a
// TCP stream: versions 3.1, 3.1.1 and 5.0. It keeps what an analyst needs
// (types, client identifiers, topics, quality of service, retained flags,
// reason codes, sizes) and never the content of a password.
package mqtt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Control packet types.
const (
	TypeConnect     = 1
	TypeConnAck     = 2
	TypePublish     = 3
	TypePubAck      = 4
	TypePubRec      = 5
	TypePubRel      = 6
	TypePubComp     = 7
	TypeSubscribe   = 8
	TypeSubAck      = 9
	TypeUnsubscribe = 10
	TypeUnsubAck    = 11
	TypePingReq     = 12
	TypePingResp    = 13
	TypeDisconnect  = 14
	TypeAuth        = 15
)

// Protocol levels.
const (
	V31  = 3
	V311 = 4
	V5   = 5
)

// MaxPacket is the largest packet Parse reads whole. Larger ones are read
// by their head only: see Head.
const MaxPacket = 256 << 10

// Errors Parse returns.
var (
	// ErrShort means the packet is not all there yet.
	ErrShort = errors.New("packet incomplete")
	// ErrMalformed means the bytes break the protocol.
	ErrMalformed = errors.New("malformed MQTT")
	// ErrNotMQTT means the stream does not start like MQTT.
	ErrNotMQTT = errors.New("not MQTT")
)

// Filter is one topic filter of a SUBSCRIBE or UNSUBSCRIBE.
type Filter struct {
	Topic string `json:"topic"`
	QoS   uint8  `json:"qos"`
}

// Connect holds what a CONNECT says. The password is never kept: only
// whether there was one.
type Connect struct {
	Protocol    string `json:"protocol"`
	Level       uint8  `json:"level"`
	Clean       bool   `json:"clean"`
	KeepAlive   uint16 `json:"keepAlive"`
	ClientID    string `json:"clientId"`
	Will        bool   `json:"will"`
	WillTopic   string `json:"willTopic,omitempty"`
	WillQoS     uint8  `json:"willQos,omitempty"`
	WillRetain  bool   `json:"willRetain,omitempty"`
	HasUsername bool   `json:"hasUsername"`
	Username    string `json:"username,omitempty"`
	HasPassword bool   `json:"hasPassword"`
	// Password is only used when writing a packet.
	Password string `json:"-"`
}

// Packet is one control packet.
type Packet struct {
	Type  uint8
	Flags uint8
	// Size is the whole packet on the wire, header included.
	Size int
	// ID is the packet identifier, when the type has one.
	ID uint16
	// PUBLISH.
	Topic   string
	QoS     uint8
	Retain  bool
	Dup     bool
	Alias   uint16
	Payload []byte
	// PayloadSize is the size of the payload, also when Head kept only
	// its start.
	PayloadSize int
	// CONNECT.
	Connect *Connect
	// CONNACK, PUBACK and the rest, DISCONNECT, AUTH: the return or
	// reason code.
	Code           uint8
	SessionPresent bool
	// SUBSCRIBE and UNSUBSCRIBE.
	Filters []Filter
	// SUBACK and UNSUBACK.
	Codes []uint8
}

// header reads the fixed header: type, flags and remaining length.
func header(b []byte) (typ, flags uint8, rem, hlen int, err error) {
	if len(b) < 2 {
		return 0, 0, 0, 0, ErrShort
	}
	typ, flags = b[0]>>4, b[0]&0x0f
	mul := 1
	for i := 1; ; i++ {
		if i > 4 {
			return 0, 0, 0, 0, ErrMalformed
		}
		if i >= len(b) {
			return 0, 0, 0, 0, ErrShort
		}
		rem += int(b[i]&0x7f) * mul
		mul *= 128
		if b[i]&0x80 == 0 {
			return typ, flags, rem, i + 1, nil
		}
	}
}

// Len returns the size of the packet that starts b, or ErrShort if even
// its header is not there.
func Len(b []byte) (int, error) {
	_, _, rem, hlen, err := header(b)
	if err != nil {
		return 0, err
	}
	return hlen + rem, nil
}

// reader walks the variable header and payload of one packet.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() uint8 {
	v := r.take(1)
	if v == nil {
		return 0
	}
	return v[0]
}

func (r *reader) u16() uint16 {
	v := r.take(2)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}

func (r *reader) varint() int {
	n, mul := 0, 1
	for i := 0; i < 4; i++ {
		c := r.u8()
		if r.bad {
			return 0
		}
		n += int(c&0x7f) * mul
		mul *= 128
		if c&0x80 == 0 {
			return n
		}
	}
	r.bad = true
	return 0
}

func (r *reader) bytes() []byte { return r.take(int(r.u16())) }

func (r *reader) str() string {
	v := r.bytes()
	if !utf8.Valid(v) {
		r.bad = true
	}
	return string(v)
}

// Property identifiers hivemoth reads. Every other property is skipped by
// its type.
const propTopicAlias = 0x23

// props reads a block of MQTT 5 properties and returns the topic alias,
// if there was one.
func (r *reader) props() uint16 {
	n := r.varint()
	d := &reader{b: r.take(n)}
	if r.bad {
		return 0
	}
	var alias uint16
	for len(d.b) > 0 && !d.bad {
		id := d.varint()
		switch id {
		case 0x01, 0x17, 0x19, 0x24, 0x25, 0x28, 0x29, 0x2a:
			d.u8()
		case 0x13, 0x21, 0x22:
			d.u16()
		case propTopicAlias:
			alias = d.u16()
		case 0x02, 0x11, 0x18, 0x27:
			d.take(4)
		case 0x0b:
			d.varint()
		case 0x03, 0x08, 0x12, 0x15, 0x1a, 0x1c, 0x1f:
			d.str()
		case 0x09, 0x16:
			d.bytes()
		case 0x26:
			d.str()
			d.str()
		default:
			d.bad = true
		}
	}
	if d.bad {
		r.bad = true
	}
	return alias
}

// Parse reads the packet at the start of b. version is the protocol level
// the client asked for, or 0 before the CONNECT has been read. It returns
// the packet and the bytes it used, ErrShort if the packet is not all
// there, or ErrMalformed.
func Parse(b []byte, version uint8) (Packet, int, error) {
	typ, flags, rem, hlen, err := header(b)
	if err != nil {
		return Packet{}, 0, err
	}
	if hlen+rem > len(b) {
		return Packet{}, 0, ErrShort
	}
	p := Packet{Type: typ, Flags: flags, Size: hlen + rem}
	r := &reader{b: b[hlen : hlen+rem]}
	if err := p.body(r, version, false); err != nil {
		return Packet{}, 0, err
	}
	return p, p.Size, nil
}

// Head reads a PUBLISH too large to hold whole from the first bytes of it:
// its topic, flags, identifier and size, and the start of the payload. b
// must hold at least the header, topic and identifier.
func Head(b []byte, version uint8) (Packet, error) {
	typ, flags, rem, hlen, err := header(b)
	if err != nil {
		return Packet{}, err
	}
	if typ != TypePublish {
		return Packet{}, ErrMalformed
	}
	p := Packet{Type: typ, Flags: flags, Size: hlen + rem}
	r := &reader{b: b[hlen:min(len(b), hlen+rem)]}
	have := len(r.b)
	if err := p.body(r, version, true); err != nil {
		return Packet{}, err
	}
	p.PayloadSize = rem - (have - len(r.b))
	return p, nil
}

func (p *Packet) body(r *reader, version uint8, head bool) error {
	v5 := version == V5
	switch p.Type {
	case TypeConnect:
		c, err := readConnect(r)
		if err != nil {
			return err
		}
		p.Connect = c
	case TypeConnAck:
		p.SessionPresent = r.u8()&1 == 1
		p.Code = r.u8()
		if v5 && len(r.b) > 0 {
			r.props()
		}
	case TypePublish:
		p.QoS = p.Flags >> 1 & 3
		p.Retain = p.Flags&1 == 1
		p.Dup = p.Flags&8 == 8
		if p.QoS == 3 {
			return ErrMalformed
		}
		p.Topic = r.str()
		if p.QoS > 0 {
			p.ID = r.u16()
		}
		if v5 && !r.bad {
			p.Alias = r.props()
		}
		if r.bad {
			return ErrMalformed
		}
		if p.Topic == "" && p.Alias == 0 || strings.ContainsAny(p.Topic, "+#") {
			return ErrMalformed
		}
		// Head keeps what has arrived of the payload; Parse all of it.
		p.Payload = r.b
		if !head {
			p.PayloadSize = len(r.b)
		}
		return nil
	case TypePubAck, TypePubRec, TypePubRel, TypePubComp:
		if (p.Type == TypePubRel) != (p.Flags == 2) {
			return ErrMalformed
		}
		p.ID = r.u16()
		if v5 && len(r.b) > 0 {
			p.Code = r.u8()
			if len(r.b) > 0 {
				r.props()
			}
		}
	case TypeSubscribe, TypeUnsubscribe:
		if p.Flags != 2 {
			return ErrMalformed
		}
		p.ID = r.u16()
		if v5 {
			r.props()
		}
		for len(r.b) > 0 && !r.bad {
			f := Filter{Topic: r.str()}
			if p.Type == TypeSubscribe {
				f.QoS = r.u8() & 3
			}
			if !ValidFilter(f.Topic) {
				return ErrMalformed
			}
			p.Filters = append(p.Filters, f)
		}
		if len(p.Filters) == 0 {
			return ErrMalformed
		}
	case TypeSubAck, TypeUnsubAck:
		p.ID = r.u16()
		if v5 {
			r.props()
		}
		p.Codes = append([]uint8(nil), r.b...)
		r.b = nil
	case TypePingReq, TypePingResp:
	case TypeDisconnect, TypeAuth:
		if len(r.b) > 0 {
			p.Code = r.u8()
			if len(r.b) > 0 {
				r.props()
			}
		}
	default:
		return ErrMalformed
	}
	if r.bad || len(r.b) > 0 && p.Type != TypeConnect {
		return ErrMalformed
	}
	return nil
}

func readConnect(r *reader) (*Connect, error) {
	c := &Connect{Protocol: r.str(), Level: r.u8()}
	switch {
	case r.bad:
		return nil, ErrMalformed
	case c.Protocol == "MQTT" && (c.Level == V311 || c.Level == V5), c.Protocol == "MQIsdp" && c.Level == V31:
	default:
		return nil, ErrNotMQTT
	}
	fl := r.u8()
	if fl&1 == 1 {
		return nil, ErrMalformed
	}
	c.Clean = fl&2 == 2
	c.Will = fl&4 == 4
	c.WillQoS = fl >> 3 & 3
	c.WillRetain = fl&32 == 32
	c.HasPassword = fl&64 == 64
	c.HasUsername = fl&128 == 128
	c.KeepAlive = r.u16()
	if c.Level == V5 {
		r.props()
	}
	c.ClientID = r.str()
	if c.Will {
		if c.Level == V5 {
			r.props()
		}
		c.WillTopic = r.str()
		r.bytes()
	}
	if c.HasUsername {
		c.Username = r.str()
	}
	if c.HasPassword {
		r.bytes()
	}
	if r.bad || len(r.b) > 0 || !c.Will && (c.WillQoS != 0 || c.WillRetain) {
		return nil, ErrMalformed
	}
	return c, nil
}

// Start reports whether b looks like the first packet a client sends: a
// CONNECT naming the MQTT protocol. It needs only the first bytes.
func Start(b []byte) bool {
	if len(b) < 2 || b[0] != TypeConnect<<4 {
		return false
	}
	_, _, _, hlen, err := header(b)
	if err != nil {
		return false
	}
	rest := b[hlen:]
	return strings.HasPrefix(string(rest), "\x00\x04MQTT") || strings.HasPrefix(string(rest), "\x00\x06MQIsdp")
}

// ValidFilter reports whether f is a well-formed topic filter: '#' only as
// the last level, '+' only as a whole level.
func ValidFilter(f string) bool {
	if f == "" || !utf8.ValidString(f) {
		return false
	}
	levels := strings.Split(f, "/")
	for i, l := range levels {
		switch {
		case l == "#" && i != len(levels)-1:
			return false
		case l != "#" && l != "+" && strings.ContainsAny(l, "#+"):
			return false
		}
	}
	return true
}

// Match reports whether topic matches filter. Topics that start with '$'
// match only filters that name the '$' level, as brokers do.
func Match(filter, topic string) bool {
	fs, ts := strings.Split(filter, "/"), strings.Split(topic, "/")
	if strings.HasPrefix(topic, "$") && (fs[0] == "#" || fs[0] == "+") {
		return false
	}
	for i, f := range fs {
		switch {
		case f == "#":
			return true
		case i >= len(ts):
			return false
		case f != "+" && f != ts[i]:
			return false
		}
	}
	return len(fs) == len(ts)
}

// Wildcard reports whether a filter takes in every topic, or every topic
// under '$SYS'.
func Wildcard(f string) bool {
	return f == "#" || f == "+/#" || strings.HasPrefix(f, "$SYS/") && strings.HasSuffix(f, "#")
}

var typeNames = [...]string{"", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP",
	"SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT", "AUTH"}

// TypeName names a control packet type.
func TypeName(t uint8) string {
	if t > 0 && int(t) < len(typeNames) {
		return typeNames[t]
	}
	return fmt.Sprintf("type %d", t)
}

// VersionName names a protocol level.
func VersionName(level uint8) string {
	switch level {
	case V31:
		return "3.1"
	case V311:
		return "3.1.1"
	case V5:
		return "5.0"
	}
	return fmt.Sprintf("level %d", level)
}

var connack3 = []string{"accepted", "unacceptable protocol version", "identifier rejected", "server unavailable", "bad user name or password", "not authorized"}

var reasons5 = map[uint8]string{
	0x00: "success", 0x04: "disconnect with will", 0x80: "unspecified error", 0x81: "malformed packet", 0x82: "protocol error",
	0x83: "implementation specific error", 0x84: "unsupported protocol version", 0x85: "client identifier not valid",
	0x86: "bad user name or password", 0x87: "not authorized", 0x88: "server unavailable", 0x89: "server busy",
	0x8a: "banned", 0x8b: "server shutting down", 0x8c: "bad authentication method", 0x8d: "keep alive timeout",
	0x8e: "session taken over", 0x8f: "topic filter invalid", 0x90: "topic name invalid", 0x93: "receive maximum exceeded",
	0x95: "packet too large", 0x96: "message rate too high", 0x97: "quota exceeded", 0x98: "administrative action",
	0x9c: "use another server", 0x9d: "server moved", 0x9f: "connection rate exceeded",
}

// CodeName names a CONNACK return code (versions 3.1 and 3.1.1) or a
// reason code (version 5).
func CodeName(code, version uint8) string {
	if version != V5 {
		if int(code) < len(connack3) {
			return connack3[code]
		}
		return fmt.Sprintf("code %d", code)
	}
	if n, ok := reasons5[code]; ok {
		return n
	}
	return fmt.Sprintf("reason 0x%02x", code)
}

// AuthRefused reports whether a CONNACK code refuses the connection over
// its credentials.
func AuthRefused(code, version uint8) bool {
	if version != V5 {
		return code == 4 || code == 5
	}
	return code == 0x86 || code == 0x87 || code == 0x8a || code == 0x8c
}

// TakenOver is the version 5 DISCONNECT reason a broker sends when another
// connection takes over the session.
const TakenOver = 0x8e
