package mqtt

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func connect(level uint8) Packet {
	proto := "MQTT"
	if level == V31 {
		proto = "MQIsdp"
	}
	return Packet{Type: TypeConnect, Connect: &Connect{Protocol: proto, Level: level, Clean: true, KeepAlive: 60, ClientID: "sensor-hall1-07",
		Will: true, WillTopic: "site/hall1/sensor-07/status", WillQoS: 1, WillRetain: true,
		HasUsername: true, Username: "sensor", HasPassword: true, Password: "example-only"}}
}

func roundTrip(t *testing.T, p Packet, version uint8) Packet {
	t.Helper()
	b := Marshal(p, version)
	got, n, err := Parse(b, version)
	if err != nil || n != len(b) || got.Size != len(b) {
		t.Fatalf("%s v%d: %v %d/%d", TypeName(p.Type), version, err, n, len(b))
	}
	return got
}

func TestConnectRoundTrip(t *testing.T) {
	for _, level := range []uint8{V31, V311, V5} {
		p := connect(level)
		b := Marshal(p, level)
		if !Start(b) {
			t.Fatalf("v%d: not a start", level)
		}
		got := roundTrip(t, p, level)
		c := got.Connect
		want := *p.Connect
		want.Password = ""
		if *c != want {
			t.Fatalf("v%d: %+v", level, c)
		}
		if bytes.Contains(b, []byte("example-only")) == false {
			t.Fatal("password not written")
		}
	}
	anon := Packet{Type: TypeConnect, Connect: &Connect{Protocol: "MQTT", Level: V311, ClientID: ""}}
	if c := roundTrip(t, anon, V311).Connect; c.HasUsername || c.HasPassword || c.Will || c.Clean {
		t.Fatalf("%+v", c)
	}
}

func TestPublishRoundTrip(t *testing.T) {
	for _, v := range []uint8{V311, V5} {
		p := Packet{Type: TypePublish, Topic: "site/hall1/temp", QoS: 1, Retain: true, Dup: true, ID: 7, Payload: []byte(`{"c":21.5}`)}
		got := roundTrip(t, p, v)
		if got.Topic != p.Topic || got.QoS != 1 || !got.Retain || !got.Dup || got.ID != 7 || string(got.Payload) != `{"c":21.5}` || got.PayloadSize != 10 {
			t.Fatalf("v%d: %+v", v, got)
		}
		q0 := roundTrip(t, Packet{Type: TypePublish, Topic: "a/b", Payload: []byte("x")}, v)
		if q0.ID != 0 || q0.QoS != 0 || q0.Retain {
			t.Fatalf("%+v", q0)
		}
	}
	alias := roundTrip(t, Packet{Type: TypePublish, Alias: 4, Payload: []byte("1")}, V5)
	if alias.Topic != "" || alias.Alias != 4 {
		t.Fatalf("%+v", alias)
	}
	big := Marshal(Packet{Type: TypePublish, Topic: "cam/1/frame", QoS: 1, ID: 9, Payload: make([]byte, 300000)}, V311)
	if n, err := Len(big[:5]); err != nil || n != len(big) {
		t.Fatal(n, err)
	}
	h, err := Head(big[:40], V311)
	if err != nil || h.Topic != "cam/1/frame" || h.ID != 9 || h.Size != len(big) || len(h.Payload) != 40-4-2-11-2 || h.PayloadSize != 300000 {
		t.Fatalf("%+v %v", h, err)
	}
	if _, _, err := Parse(big[:1000], V311); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
}

func TestOtherPackets(t *testing.T) {
	for _, v := range []uint8{V311, V5} {
		ack := roundTrip(t, Packet{Type: TypeConnAck, SessionPresent: true, Code: 5}, v)
		if !ack.SessionPresent || ack.Code != 5 {
			t.Fatalf("%+v", ack)
		}
		for _, typ := range []uint8{TypePubAck, TypePubRec, TypePubRel, TypePubComp} {
			if got := roundTrip(t, Packet{Type: typ, ID: 300}, v); got.ID != 300 {
				t.Fatalf("%+v", got)
			}
		}
		sub := roundTrip(t, Packet{Type: TypeSubscribe, ID: 2, Filters: []Filter{{"site/+/temp", 1}, {"#", 0}}}, v)
		if !slices.Equal(sub.Filters, []Filter{{"site/+/temp", 1}, {"#", 0}}) {
			t.Fatalf("%+v", sub)
		}
		unsub := roundTrip(t, Packet{Type: TypeUnsubscribe, ID: 3, Filters: []Filter{{Topic: "a/#"}}}, v)
		if unsub.Filters[0].Topic != "a/#" {
			t.Fatalf("%+v", unsub)
		}
		suback := roundTrip(t, Packet{Type: TypeSubAck, ID: 2, Codes: []uint8{1, 0x80}}, v)
		if !slices.Equal(suback.Codes, []uint8{1, 0x80}) {
			t.Fatalf("%+v", suback)
		}
		roundTrip(t, Packet{Type: TypeUnsubAck, ID: 3}, v)
		roundTrip(t, Packet{Type: TypePingReq}, v)
		roundTrip(t, Packet{Type: TypePingResp}, v)
		roundTrip(t, Packet{Type: TypeDisconnect}, v)
	}
	if got := roundTrip(t, Packet{Type: TypePubAck, ID: 1, Code: 0x10}, V5); got.Code != 0x10 {
		t.Fatalf("%+v", got)
	}
	if got := roundTrip(t, Packet{Type: TypeDisconnect, Code: TakenOver}, V5); got.Code != TakenOver {
		t.Fatalf("%+v", got)
	}
	if got := roundTrip(t, Packet{Type: TypeAuth, Code: 0x18}, V5); got.Code != 0x18 {
		t.Fatalf("%+v", got)
	}
	// Properties of every type are skipped.
	props := []byte{0x01, 1, 0x13, 0, 1, 0x02, 0, 0, 0, 1, 0x0b, 5, 0x03, 0, 1, 'x', 0x09, 0, 1, 'y', 0x26, 0, 1, 'k', 0, 1, 'v'}
	body := append([]byte{0, 1, 'a', 0, 9, byte(len(props))}, props...)
	b := append([]byte{TypePublish<<4 | 2, byte(len(body))}, body...)
	if p, _, err := Parse(b, V5); err != nil || p.Topic != "a" || p.ID != 9 {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestStream(t *testing.T) {
	var stream []byte
	for _, p := range []Packet{connect(V311), {Type: TypePingReq}, {Type: TypePublish, Topic: "a", Payload: []byte("1")}} {
		stream = append(stream, Marshal(p, V311)...)
	}
	var types []uint8
	for len(stream) > 0 {
		p, n, err := Parse(stream, V311)
		if err != nil {
			t.Fatal(err)
		}
		types = append(types, p.Type)
		stream = stream[n:]
	}
	if !slices.Equal(types, []uint8{TypeConnect, TypePingReq, TypePublish}) {
		t.Fatal(types)
	}
}

func TestMalformed(t *testing.T) {
	pub := Marshal(Packet{Type: TypePublish, Topic: "a/b", QoS: 1, ID: 1, Payload: []byte("x")}, V311)
	cases := map[string]struct {
		b    []byte
		v    uint8
		want error
	}{
		"empty":          {nil, V311, ErrShort},
		"half length":    {[]byte{0x30, 0x80}, V311, ErrShort},
		"long length":    {[]byte{0x30, 0xff, 0xff, 0xff, 0xff, 0x01}, V311, ErrMalformed},
		"cut":            {pub[:len(pub)-1], V311, ErrShort},
		"qos 3":          {[]byte{0x36, 0x05, 0, 1, 'a', 0, 1}, V311, ErrMalformed},
		"wildcard topic": {[]byte{0x30, 0x04, 0, 2, 'a', '#'}, V311, ErrMalformed},
		"no topic":       {[]byte{0x30, 0x03, 0, 0, 'x'}, V311, ErrMalformed},
		"bad utf8":       {[]byte{0x30, 0x04, 0, 2, 0xff, 0xfe}, V311, ErrMalformed},
		"type 0":         {[]byte{0x00, 0x00}, V311, ErrMalformed},
		"pubrel flags":   {[]byte{0x60, 0x02, 0, 1}, V311, ErrMalformed},
		"puback flags":   {[]byte{0x42, 0x02, 0, 1}, V311, ErrMalformed},
		"sub flags":      {[]byte{0x80, 0x06, 0, 1, 0, 1, 'a', 0}, V311, ErrMalformed},
		"sub empty":      {[]byte{0x82, 0x02, 0, 1}, V311, ErrMalformed},
		"sub filter":     {[]byte{0x82, 0x07, 0, 1, 0, 2, '#', 'a', 0}, V311, ErrMalformed},
		"ping extra":     {[]byte{0xc0, 0x01, 0}, V311, ErrMalformed},
		"connack short":  {[]byte{0x20, 0x01, 0}, V311, ErrMalformed},
		"bad property":   {[]byte{0x30, 0x06, 0, 1, 'a', 2, 0x7f, 0}, V5, ErrMalformed},
		"long property":  {[]byte{0x30, 0x05, 0, 1, 'a', 9, 0}, V5, ErrMalformed},
		"other protocol": {[]byte{0x10, 0x07, 0, 4, 'H', 'T', 'T', 'P', 4}, V311, ErrNotMQTT},
		"wrong level":    {[]byte{0x10, 0x07, 0, 4, 'M', 'Q', 'T', 'T', 3}, V311, ErrNotMQTT},
		"connect cut":    {[]byte{0x10, 0x08, 0, 4, 'M', 'Q', 'T', 'T', 4, 0}, V311, ErrMalformed},
		"reserved flag":  {[]byte{0x10, 0x0c, 0, 4, 'M', 'Q', 'T', 'T', 4, 1, 0, 60, 0, 0}, V311, ErrMalformed},
		"will qos alone": {[]byte{0x10, 0x0c, 0, 4, 'M', 'Q', 'T', 'T', 4, 8, 0, 60, 0, 0}, V311, ErrMalformed},
		"connect extra":  {[]byte{0x10, 0x0d, 0, 4, 'M', 'Q', 'T', 'T', 4, 0, 0, 60, 0, 0, 1}, V311, ErrMalformed},
		"protocol cut":   {[]byte{0x10, 0x02, 0, 4}, V311, ErrMalformed},
	}
	for name, c := range cases {
		if _, _, err := Parse(c.b, c.v); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Len([]byte{0x30}); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := Head([]byte{0x30}, V311); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := Head([]byte{0x20, 0x02, 0, 0}, V311); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := Head([]byte{0x32, 0x40, 0, 9, 'a'}, V311); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	for _, b := range [][]byte{nil, {0x10}, {0x20, 0x02, 0, 0}, {0x10, 0xff, 0xff, 0xff, 0xff, 0x01}, {0x10, 0x07, 0, 4, 'H', 'T', 'T', 'P', 4}} {
		if Start(b) {
			t.Fatalf("% x", b)
		}
	}
}

func TestTopics(t *testing.T) {
	for _, c := range []struct {
		filter, topic string
		want          bool
	}{
		{"site/+/temp", "site/hall1/temp", true},
		{"site/+/temp", "site/hall1/hum", false},
		{"site/#", "site/hall1/temp", true},
		{"site/#", "site", true},
		{"#", "site/hall1", true},
		{"#", "$SYS/broker/uptime", false},
		{"+/broker/uptime", "$SYS/broker/uptime", false},
		{"$SYS/#", "$SYS/broker/uptime", true},
		{"site/hall1", "site/hall1/temp", false},
		{"site/hall1/temp", "site/hall1", false},
		{"site/+", "site/hall1/temp", false},
	} {
		if got := Match(c.filter, c.topic); got != c.want {
			t.Errorf("Match(%q, %q) = %v", c.filter, c.topic, got)
		}
	}
	for f, want := range map[string]bool{"a/b": true, "a/+/c": true, "#": true, "a/#": true, "": false, "a/#/b": false, "a+/b": false, "a/b#": false, "\xff": false} {
		if ValidFilter(f) != want {
			t.Errorf("ValidFilter(%q)", f)
		}
	}
	for f, want := range map[string]bool{"#": true, "+/#": true, "$SYS/#": true, "$SYS/broker/#": true, "site/#": false, "$SYS/broker/uptime": false} {
		if Wildcard(f) != want {
			t.Errorf("Wildcard(%q)", f)
		}
	}
}

func TestNames(t *testing.T) {
	if TypeName(TypePublish) != "PUBLISH" || TypeName(TypeAuth) != "AUTH" || TypeName(0) != "type 0" {
		t.Fatal(TypeName(0))
	}
	if VersionName(V31) != "3.1" || VersionName(V311) != "3.1.1" || VersionName(V5) != "5.0" || VersionName(9) != "level 9" {
		t.Fatal(VersionName(9))
	}
	if CodeName(4, V311) != "bad user name or password" || CodeName(9, V311) != "code 9" ||
		CodeName(0x86, V5) != "bad user name or password" || CodeName(TakenOver, V5) != "session taken over" || CodeName(0x7e, V5) != "reason 0x7e" {
		t.Fatal(CodeName(9, V311))
	}
	for _, c := range []struct {
		code, v uint8
		want    bool
	}{{4, V311, true}, {5, V31, true}, {2, V311, false}, {0, V311, false}, {0x86, V5, true}, {0x87, V5, true}, {0x8a, V5, true}, {0x88, V5, false}} {
		if AuthRefused(c.code, c.v) != c.want {
			t.Errorf("AuthRefused(%#x, %d)", c.code, c.v)
		}
	}
}
