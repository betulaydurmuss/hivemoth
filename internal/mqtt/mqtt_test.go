package mqtt

import (
	"bytes"
	"errors"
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
