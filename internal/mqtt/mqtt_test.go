package mqtt

import (
	"bytes"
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
