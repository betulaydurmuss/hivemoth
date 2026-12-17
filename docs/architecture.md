# Architecture

hivemoth is one binary in plain Go with no dependencies. A packet goes
through the same steps whether it comes from a file, a file that is still
growing, an upload or the built-in demo.

```mermaid
flowchart TB
    subgraph input
        F[file or stdin] --> PR[pcap.Reader<br/>pcap, pcapng]
        G[growing file] --> FO[pcap.Follow] --> PR
        U[upload] --> PR
        DM[demo.Frames]
    end
    PR --> CA[capture.Capture]
    DM --> CA
    CA --> DE[packet.Decode<br/>link, IP, TCP]
    DE --> HV[hive.Hive<br/>connections, reassembly]
    HV --> MQ[mqtt.Parse<br/>control packets, properties]
    MQ --> HV
    PO[policy.Policy] --> HV
    HV --> V[views<br/>sessions, topics, clients,<br/>brokers, activity, findings]
    V --> RE[report<br/>table, json, markdown]
    V --> SV[server<br/>JSON API, SSE, panel]
```

| Package | Role |
|---|---|
| `internal/pcap` | Reads classic pcap and pcapng, both byte orders and every timestamp resolution; `Follow` turns a file being written into a stream; writes pcap for the demo. |
| `internal/packet` | Decodes Ethernet (with VLAN tags), Linux cooked v1 and v2, BSD loopback and raw IP down to TCP; builds segments with correct checksums for tests and the demo. |
| `internal/mqtt` | Reads every control packet of MQTT 3.1, 3.1.1 and 5.0, with v5 properties; matches topic filters; names codes. Writes packets for tests and the demo. |
| `internal/policy` | Reads, checks and writes policy files. |
| `internal/hive` | The engine: follows connections, puts streams back together, builds sessions and topics and raises findings; drafts a policy. |
| `internal/capture` | Ties a source of frames to a hive; safe for the server to read while frames arrive. |
| `internal/report` | Writes the views as a table, JSON or Markdown. |
| `internal/server` | The JSON API, the change stream and the embedded panel. |
| `internal/demo` | Ten minutes of a plant's MQTT with every problem hivemoth knows. |

## From frames to streams

A frame is decoded down to TCP. Anything that is not TCP, a fragment, cut
short or of an unknown link type is counted by reason and skipped. An IPv4
header whose total length is zero (as segmentation offload writes it) is
trusted to the end of the frame; Ethernet padding is cut off by the IP
length.

A connection is keyed by its two address and port pairs in a fixed order,
so both directions land in the same place. A SYN on a pair that already
carried data starts a new connection. The SYN tells which side is the
client and where its sequence numbers start, and the SYN-ACK does the
same for the broker; without them the first data on a direction sets its
start, and the side that sends a CONNECT is the client.

Each direction tracks the next sequence number it expects. A segment that
starts there is read at once, one that overlaps is trimmed, a
retransmission adds nothing, and one that arrives early waits, at most 64
segments, until the gap before it is filled. A gap that is never filled
marks the direction lost: what follows cannot be split into packets with
any confidence, so the session keeps what it had and reading stops.
Sequence numbers are compared with wrapping arithmetic.

A port listed in the policy's `tls-ports` (8883 by default) is taken as
MQTT inside TLS: the connection is counted for its broker and otherwise
left alone. On any other port the first bytes from the client decide: a
CONNECT naming the protocol `MQTT` (level 4 or 5) or `MQIsdp` (level 3)
makes an MQTT session, and anything else is forgotten.

## Packets

An MQTT packet is a fixed header (type and flags), a remaining length as
a variable integer of at most four bytes, and a body. The body is parsed
for every type:

- CONNECT: protocol name and level, flags, keep alive, v5 properties,
  client identifier, will topic and payload, user name and password. The
  password is only marked as present; its bytes are never kept.
- CONNACK: session present and the return code (v3) or reason code (v5).
- PUBLISH: topic, packet identifier for QoS 1 and 2, v5 properties with
  the topic alias, and the payload. An empty topic with an alias is the
  topic the alias was set to on that direction.
- PUBACK, PUBREC, PUBREL, PUBCOMP: packet identifier and v5 reason.
- SUBSCRIBE and SUBACK, UNSUBSCRIBE and UNSUBACK: filters with QoS and
  options, and the codes granted.
- PINGREQ, PINGRESP, DISCONNECT (with its v5 reason) and AUTH.

Lengths are checked before use: a string, property or field that runs
past its packet is `ErrMalformed`, which counts against the stream and
raises `malformed`. It never stops the capture.

A packet longer than 256 KiB is not buffered whole. Once 70 KiB of it
have arrived, its head is parsed (a PUBLISH keeps its topic and the first
bytes of its payload, with the full size noted) and the rest of its bytes
are skipped as they come.

## Sessions and topics

A session runs from the CONNECT to a DISCONNECT, a reset, a close or the
end of the capture. Its state is `accepted` or `refused` by the CONNACK,
or `no answer`. It keeps its subscriptions with what was granted, counts
of publishes each way, pings, the longest silence from the client, QoS 1
and 2 exchanges still open, and its first 400 packets for the ladder.

A publish from the client is a message published on its topic; one from
the broker is a delivery. Each topic counts both, its QoS levels, sizes,
retained messages (and retained messages cleared with an empty payload),
who wrote it, who it was delivered to, and messages for each second of
the capture. It keeps the first 160 bytes of the last 8 messages, shown
as text when they are printable and as hex when not.

A client is known by the identifier it sent; one that sent an empty
identifier is known by its address.

## Checks

- `unauthorized-publish` asks the policy for each topic and each address
  that wrote it: when writer filters match the topic and none lists the
  address, the client is flagged with the topics and filters involved.
- `plaintext-credentials` counts accepted sessions whose CONNECT carried
  a password outside TLS. Refused guesses are left to the next check.
- `password-guessing` needs five refused logins from one address;
  `auth-refused` flags fewer.
- `session-takeover` flags a client identifier with two accepted
  sessions from different addresses that overlap in time, or a session a
  v5 broker ended with reason 0x8e (session taken over).
- `wildcard-subscribe` flags `#`, `+/#` and `$SYS/...#` filters.
- `publish-flood` takes the busiest second of each client against
  `max-rate`; `oversized-payload` takes each topic's largest payload
  against `max-payload`.
- `qos-unfinished` counts QoS 1 and 2 publishes without their PUBACK or
  PUBCOMP when the session ended.
- `keepalive-missed` flags a session that ended without a DISCONNECT
  after the client was silent for more than one and a half keep alives.
- `outside-client`, `unknown-broker` and `unexpected-retain` compare with
  `network`, `broker` and `retain`.

Every check, with what it means and what to do, is in
`internal/hive/catalog.go` and printed by `hivemoth checks`.

## Limits

Per capture, at most 65 536 connections are followed, 20 000 sessions
and 10 000 topics kept, 2 048 findings raised, 400 packets kept per
session and four hours of rates kept per second. Beyond that, what
arrives is counted as dropped, so a flood cannot exhaust memory. Rates
over the capture use one-second steps and double them until a capture
fits in 600.

## Policy format

A policy is a text file of statements, one per line; `#` starts a
comment, at the start of a line or after a space.

```
network 192.0.2.0/24 2001:db8:10::/48
broker 192.0.2.10:1883 192.0.2.10:8883
writer cmd/# 192.0.2.20/32
writer site/# 192.0.2.0/24
retain site/+/+/status
anonymous deny
plaintext-auth deny
tls-ports 8883
max-rate 40
max-payload 128KiB
```

Filters follow MQTT: `+` matches one level, `#` the rest, and a topic
starting with `$` is not matched by a filter starting with a wildcard. A
bad line stops loading with the file name and line number.

## The panel

The server serves a JSON API under `/api`, a stream of server-sent events
that says when a capture changed, and the page itself from files embedded
in the binary. The page is plain HTML, CSS and JavaScript modules with no
build step: hash routes for the overview, topics, clients, brokers,
sessions, findings, policy, captures and about pages, and SVG drawn with
DOM calls: the honeycomb of topics, the packet ladder of a session and
the lanes of activity. A strict content security policy allows nothing
inline.
