package mqtt

import "encoding/binary"

type writer struct{ b []byte }

func (w *writer) u8(v uint8)   { w.b = append(w.b, v) }
func (w *writer) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *writer) str(s string) { w.u16(uint16(len(s))); w.b = append(w.b, s...) } //nolint:gosec // test and demo strings are short

func varint(n int) []byte {
	var b []byte
	for {
		c := byte(n % 128)
		n /= 128
		if n > 0 {
			c |= 0x80
		}
		b = append(b, c)
		if n == 0 {
			return b
		}
	}
}

// props writes a property block that holds a topic alias, or nothing.
func (w *writer) props(alias uint16) {
	if alias == 0 {
		w.u8(0)
		return
	}
	w.u8(3)
	w.u8(propTopicAlias)
	w.u16(alias)
}

// Marshal writes p as the given protocol level would send it. It is used
// by tests and the demo; it trusts p to be well formed.
func Marshal(p Packet, version uint8) []byte {
	v5 := version == V5
	w := &writer{}
	flags := p.Flags
	switch p.Type {
	case TypeConnect:
		c := p.Connect
		w.str(c.Protocol)
		w.u8(c.Level)
		var fl uint8
		if c.Clean {
			fl |= 2
		}
		if c.Will {
			fl |= 4 | c.WillQoS<<3
			if c.WillRetain {
				fl |= 32
			}
		}
		if c.HasPassword {
			fl |= 64
		}
		if c.HasUsername {
			fl |= 128
		}
		w.u8(fl)
		w.u16(c.KeepAlive)
		if c.Level == V5 {
			w.props(0)
		}
		w.str(c.ClientID)
		if c.Will {
			if c.Level == V5 {
				w.props(0)
			}
			w.str(c.WillTopic)
			w.str("offline")
		}
		if c.HasUsername {
			w.str(c.Username)
		}
		if c.HasPassword {
			w.str(c.Password)
		}
	case TypeConnAck:
		if p.SessionPresent {
			w.u8(1)
		} else {
			w.u8(0)
		}
		w.u8(p.Code)
		if v5 {
			w.props(0)
		}
	case TypePublish:
		flags = p.QoS << 1
		if p.Retain {
			flags |= 1
		}
		if p.Dup {
			flags |= 8
		}
		w.str(p.Topic)
		if p.QoS > 0 {
			w.u16(p.ID)
		}
		if v5 {
			w.props(p.Alias)
		}
		w.b = append(w.b, p.Payload...)
	case TypePubAck, TypePubRec, TypePubRel, TypePubComp:
		if p.Type == TypePubRel {
			flags = 2
		}
		w.u16(p.ID)
		if v5 && p.Code != 0 {
			w.u8(p.Code)
		}
	case TypeSubscribe, TypeUnsubscribe:
		flags = 2
		w.u16(p.ID)
		if v5 {
			w.props(0)
		}
		for _, f := range p.Filters {
			w.str(f.Topic)
			if p.Type == TypeSubscribe {
				w.u8(f.QoS)
			}
		}
	case TypeSubAck, TypeUnsubAck:
		w.u16(p.ID)
		if v5 {
			w.props(0)
		}
		w.b = append(w.b, p.Codes...)
	case TypeDisconnect, TypeAuth:
		if v5 && p.Code != 0 {
			w.u8(p.Code)
		}
	}
	out := append([]byte{p.Type<<4 | flags}, varint(len(w.b))...)
	return append(out, w.b...)
}
