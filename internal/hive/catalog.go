package hive

// Levels of a finding.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels: bad above warn above info.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	// KindClient findings name a client identifier, or the address of a
	// client that sent none.
	KindClient = "client"
	// KindHost findings name an address: one that guessed passwords or
	// sent something unreadable.
	KindHost   = "host"
	KindBroker = "broker"
	KindTopic  = "topic"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what the finding means and why it matters.
	Why string `json:"why"`
	// Fix says what to do about it.
	Fix string `json:"fix"`
	// Policy is set on checks that run only with a policy.
	Policy bool `json:"policy,omitempty"`
}

// Checks is every finding hivemoth can raise, worst first.
var Checks = []Check{
	{"unauthorized-publish", Bad, "Publish by a client the policy does not allow",
		"A client published on a topic that a writer statement of the policy governs, from an address that statement does not list. On a command topic that can move a machine; on a sensor topic it feeds wrong values to everything that reads it.",
		"Find out what the client is. If it should publish there, add its address to the writer statement; if not, give the broker an access control list that refuses it, not only the policy.", true},
	{"plaintext-credentials", Bad, "Password sent without TLS",
		"A CONNECT carried a user name and password that the broker accepted, on a connection hivemoth could read, so anyone on the path could read them too. MQTT passwords are often shared by a whole fleet of devices. Refused passwords are left to the login findings.",
		"Move the clients to MQTT over TLS (usually port 8883) and change the passwords that were sent in the clear. If the network is built to be trusted, say so with plaintext-auth allow.", false},
	{"password-guessing", Bad, "Many refused logins from one address",
		"The broker refused the credentials of one address again and again. A device with a wrong password retries a few times; a long run of refusals, often with different user names, is someone guessing.",
		"Block the address if it is not yours. Make sure the broker limits failed logins, and that no account has a default or short password.", false},
	{"session-takeover", Bad, "One client identifier connected from two places",
		"A client connected with an identifier that another open connection, from a different address, was already using. The broker drops the older connection, so whoever connects second takes over the session, its subscriptions and the messages queued for it.",
		"Check which of the two addresses is the real client. Give every device its own identifier and credentials, and have the broker tie identifiers to user names.", false},
	{"anonymous-session", Warn, "Broker accepted a client without a user name",
		"The broker let a client in without credentials. Anyone who can reach the broker can then read and write every topic its access rules leave open.",
		"Turn off anonymous access on the broker. If anonymous clients are wanted on this network, say so with anonymous allow.", false},
	{"auth-refused", Warn, "Refused logins",
		"The broker refused a client a few times: a wrong password, a user that is not allowed, or a banned client. Fewer refusals than guessing, but the device will keep retrying.",
		"Fix the credentials of the device, or remove it if it is not supposed to connect.", false},
	{"wildcard-subscribe", Warn, "Subscription to every topic",
		"A client subscribed to '#', '+/#' or all of '$SYS'. Dashboards and bridges do that; so does someone mapping what a broker carries before acting on it.",
		"Check that the client is a dashboard or bridge you know. Limit what the broker lets ordinary clients subscribe to.", false},
	{"outside-client", Warn, "Client from outside the networks",
		"A client from an address outside the networks the policy lists connected to a broker inside them. Brokers left reachable from outside are found and used within days.",
		"Keep the broker off the outside, or put it behind a VPN; if the client is a partner, add its network to the policy.", true},
	{"unknown-broker", Warn, "Broker the policy does not list",
		"A client spoke MQTT to a broker that is not one of those the policy lists: a test broker, a device's cloud service, or traffic leaving the network.",
		"Find out what the broker is. Add it to the policy if it belongs; otherwise block the traffic and fix the clients that use it.", true},
	{"unexpected-retain", Warn, "Retained message where none belong",
		"A client published a retained message on a topic the policy does not list for them. The broker hands a retained message to every future subscriber, so a wrong one, or a command, stays live long after it was sent.",
		"Clear the retained message by publishing an empty retained payload on the topic, and fix the client that set the flag.", true},
	{"publish-flood", Warn, "More publishes a second than allowed",
		"A client published more messages in one second than max-rate allows. A device in a loop, or a flood that slows the broker and everything subscribed.",
		"Look at what the client sent in its busiest second and fix the device or the program. Rate limits on the broker keep one client from slowing the rest.", false},
	{"oversized-payload", Warn, "Payload larger than allowed",
		"A message carried more than max-payload. Large payloads fill the memory of small subscribers and of the broker's queues.",
		"Send large data another way (a file store with a link in the message), or raise max-payload if the size is expected.", false},
	{"qos-unfinished", Warn, "Messages never acknowledged",
		"QoS 1 or 2 messages were sent but their acknowledgement never came before the connection ended. The sender will resend them; with QoS 1 that means duplicates, and a stuck QoS 2 exchange can block a client.",
		"Look at how the sessions ended: a broker that drops connections under load, or a client that disconnects too early.", false},
	{"keepalive-missed", Warn, "Client went silent past its keep alive",
		"A client sent nothing for more than one and a half times the keep alive it asked for, and the connection ended without a DISCONNECT. The device hung, lost its network, or a middlebox dropped the idle connection.",
		"Check the device and its network. Make sure the keep alive is shorter than the idle time-outs of firewalls and NAT on the way.", false},
	{"malformed", Warn, "Unreadable MQTT",
		"Bytes on an MQTT connection could not be read as MQTT: a broken client, a fuzzer, or something else talking on the MQTT port.",
		"Find the sender. hivemoth stops reading the connection at the first unreadable packet.", false},
	{"subscribe-refused", Info, "Subscriptions the broker refused",
		"The broker refused some topic filters a client asked for. Access rules at work; repeated refusals of many filters can be a client probing what it may read.",
		"Check whether the client should have the topics; fix its configuration or its access rules.", false},
	{"old-protocol", Info, "MQTT 3.1",
		"A client spoke MQTT 3.1 (protocol name MQIsdp), the version before the standard. Old clients often lack TLS and keep defaults from years ago.",
		"Update the client library to one that speaks 3.1.1 or 5.0.", false},
	{"no-keepalive", Info, "Keep alive turned off",
		"A client asked for a keep alive of zero, so neither side notices when the other is gone and the session can hang open on a dead connection.",
		"Set a keep alive, usually 30 to 120 seconds.", false},
}

// CheckFor returns the check with a code, or an empty one.
func CheckFor(code string) Check {
	for _, c := range Checks {
		if c.Code == code {
			return c
		}
	}
	return Check{}
}
