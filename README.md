<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="hivemoth" src="docs/assets/wordmark-light.svg" width="460">
</picture>

Maps the MQTT in packet captures. hivemoth follows every MQTT session in a
pcap or pcapng file, builds the tree of topics with their rates, quality
of service, retained messages, writers and readers, and flags passwords
in the clear, password guessing, hijacked client identifiers, wildcard
subscriptions, floods, oversized payloads and publishes the site's policy
does not allow.

[![ci](https://github.com/betulaydurmuss/hivemoth/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/hivemoth/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/hivemoth/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/hivemoth/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-0f766e)
[![MIT](https://img.shields.io/badge/license-MIT-4a4f46)](LICENSE)

## What it does

MQTT carries the sensors, controllers and dashboards of many plants and
buildings. It is small and trusting: a client names itself, optionally
gives a user name and a password, and may then publish on any topic the
broker lets it. Plenty of brokers still run on port 1883 without TLS, with
anonymous access on, and with no rule about who may write where. A
capture of that traffic shows exactly who talks to the broker and what
they say.

hivemoth reads a pcap or pcapng capture, decodes Ethernet, Linux cooked,
loopback and raw IP frames down to TCP, puts each direction of a
connection back in order, recognises MQTT by its CONNECT on any port and
parses every control packet of MQTT 3.1, 3.1.1 and 5.0, properties and
topic aliases included. From them it builds:

- **sessions**: each connection from CONNECT to its end, with the client
  identifier, user name, version, keep alive, clean start, will, the
  broker's answer, subscriptions with what was granted, every packet each
  way and how it ended;
- **topics**: every topic that saw a PUBLISH, with messages a second, the
  busiest second, QoS 0/1/2, sizes, retained messages, writers, readers
  and the first bytes of recent messages;
- **clients** and **brokers**: each client identifier with the addresses
  it came from and what it wrote, and each broker with its sessions,
  refusals and versions. A broker on a TLS port is counted, not read.

It checks them against a **policy** that names the local networks, the
brokers clients may use, which addresses may publish under which topic
filters, which topics may hold a retained message, whether anonymous
sessions and passwords without TLS are allowed, and how fast and how
large publishes may be, and raises **findings**: 18 checks, from a client
that goes quiet past its keep alive to a laptop publishing a retained
stop command to a production line.

hivemoth only reads files. It never sends a packet, never connects to a
broker and never shows a password. It has no dependencies beyond the Go
standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo plant] --> C
    R --> C[capture]
    C --> K[packet<br/>Ethernet, SLL, IPv4, IPv6, TCP]
    K --> H[hive<br/>reassembly, sessions, topics]
    H --> M[mqtt<br/>3.1, 3.1.1, 5.0 packets]
    M --> H
    P[policy] --> H
    H --> O[report<br/>table, json, markdown]
    H --> W[panel<br/>API + SSE]
```

How the streams are put back together, how each packet is read, how each
check decides, the limits and the policy format are described in
[docs/architecture.md](docs/architecture.md).

## Screenshots

The overview: the verdict, the counts, then the topic hive. Each cell is
one topic and each comb a first level of the topic tree; a darker cell
carries more messages a second, a ring marks a retained message, an amber
edge a warning and red a serious finding. Below, published, delivered,
connects and refusals over the capture.

![Overview](docs/screenshots/overview.png)

One session as a ladder: the client on the left, the broker on the right,
one rung per packet with what the broker answered beside it.

![Session](docs/screenshots/session.png)

One topic: its rate over the capture, who wrote it, who read it and the
last messages, here a retained stop command the policy keeps for the line
controller.

![Topic](docs/screenshots/topic.png)

| | |
|---|---|
| ![Topics](docs/screenshots/topics.png) | ![Clients](docs/screenshots/clients.png) |
| ![Client](docs/screenshots/client.png) | ![Brokers](docs/screenshots/brokers.png) |
| ![Findings](docs/screenshots/findings.png) | ![Policy](docs/screenshots/policy.png) |

## Install

```sh
go install github.com/betulaydurmuss/hivemoth/cmd/hivemoth@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/hivemoth/releases).

## Capturing

MQTT is read packet by packet, so capture whole frames and capture from
before the clients connect: a session whose CONNECT happened before the
capture began is not followed.

```sh
tcpdump -i eth0 -s 0 -w mqtt.pcap 'tcp port 1883 or tcp port 8883'
```

To find MQTT on ports nobody expected, capture all TCP instead; hivemoth
recognises a session by its CONNECT, on any port. Sessions on a TLS port
(8883 unless the policy says otherwise) are counted for their broker and
otherwise left alone.

## Usage

```sh
# Audit a capture against the policy of the site
hivemoth audit -policy site.policy mqtt.pcap

# Only the serious findings, as Markdown for a ticket
hivemoth audit -policy site.policy -level bad -format markdown mqtt.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
hivemoth audit -policy site.policy -fail-on bad mqtt.pcap

# The topics, and one in full
hivemoth topics mqtt.pcap
hivemoth topic -name site/hall1/press-07/vib mqtt.pcap

# Clients, brokers and sessions, and one of each
hivemoth clients mqtt.pcap
hivemoth client -id sensor-hall1-03 mqtt.pcap
hivemoth brokers -format json mqtt.pcap
hivemoth broker -addr 192.0.2.10:1883 mqtt.pcap
hivemoth sessions mqtt.pcap
hivemoth session -id s2 mqtt.pcap

# Draft a policy from a capture of a healthy network, check it
hivemoth learn -o site.policy mqtt.pcap
hivemoth policy -check site.policy

# Every finding hivemoth can raise
hivemoth checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
hivemoth serve -policy site.policy mqtt.pcap other.pcapng
hivemoth serve -follow -policy site.policy /tmp/mqtt.pcap
hivemoth serve -demo                      # http://127.0.0.1:8768/

# Write the demo capture and its policy to look at in other tools
hivemoth demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ hivemoth audit -policy demo.policy -limit 8 demo.pcap
demo.pcap  ethernet  4685 frames over 9m59s, policy demo.policy: open to misuse or under attack
32 sessions (21 accepted, 11 refused) from 29 clients to 3 brokers, 6 sessions over TLS; 28 topics, 837 messages published, 2291 messages delivered, 8 messages retained
MQTT 3.1 1, 3.1.1 27, 5.0 4; 1 unreadable
network 192.0.2.0/24
findings: 5 bad, 12 warn, 3 info

LEVEL  FINDING                SUBJECT                 SEEN  LAST      DETAIL
bad    unauthorized-publish   client sensor-hall1-03  2     09:09:58  published 2 messages on site/hall1/sensor-hall1-03/temp, which site/# keeps for other addresses
bad    unauthorized-publish   client maint-laptop     1     09:07:00  published 1 message on cmd/line1/stop, which cmd/# keeps for other addresses
bad    plaintext-credentials  client hmi-panel-1      1     09:09:59  sent the password of hmi in the clear to 192.0.2.10:1883 in 1 session
bad    password-guessing      host 198.51.100.66      9     09:03:40  was refused 9 times by 192.0.2.10:1883 (bad user name or password) trying 7 user names
bad    session-takeover       client sensor-hall1-03  1     09:05:04  was connected from 192.0.2.103, 198.51.100.70 at the same time
warn   anonymous-session      client 192.0.2.34       1     09:01:31  was let in without a user name by 192.0.2.10:1883 in 1 session
warn   auth-refused           host 192.0.2.33         2     09:05:40  was refused 2 times by 192.0.2.10:1883 (not authorized) trying 1 user name: printer
warn   wildcard-subscribe     client historian        1     09:09:59  subscribed to #
```

```
$ hivemoth topics -policy demo.policy demo.pcap
TOPIC                              PUBLISHED  DELIVERED  QOS 0/1/2  RETAINED  SIZE             PEAK/S  WRITERS          READERS                 WORST
arm/4/pos                          16         0          0/0/16     0         17 B             1       arm-04           historian               -
cam/12/snapshot                    2          2          0/2/0      0         300.0 KB         1       cam-12           historian               warn
cmd/line1/speed                    19         19         0/19/0     0         12 B             1       line-ctl         historian               -
cmd/line1/stop                     1          1          0/1/0      1         3 B              1       maint-laptop     historian               bad
site/hall1/press-07/vib            279        558        279/0/0    0         10 B             80      vibration-07     dash-ops, historian     -
...
```

### Policy

```
# The plant: one broker, plain and TLS.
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
```

| Statement | Meaning | Default |
|---|---|---|
| `network PREFIX...` | the local networks; a client from anywhere else is `outside-client` | taken from the clients |
| `broker ADDR:PORT...` | the brokers clients may use; any other is `unknown-broker` | any broker |
| `writer FILTER PREFIX...` | only these addresses may publish on topics the filter matches; anyone else is `unauthorized-publish`. A topic no writer filter matches is open | none (the check is off) |
| `retain FILTER...` | the topics that may hold a retained message; a retained message elsewhere is `unexpected-retain` | none (the check is off) |
| `anonymous allow\|deny` | whether a broker may let a client in without a user name | deny |
| `plaintext-auth allow\|deny` | whether a password may travel without TLS | deny |
| `tls-ports PORT...` | the ports where MQTT runs inside TLS | 8883 |
| `max-rate N` | the most publishes a second from one client before `publish-flood` | 50 |
| `max-payload SIZE` | the largest payload before `oversized-payload`, as bytes, `KiB` or `MiB` | 256KiB |

`hivemoth learn` writes a draft from a capture: the local network, every
broker that accepted a client, one writer line for each first level of
the topic tree with the addresses that wrote there, the retained topics,
and limits with room to spare (twice the busiest client, twice the
largest payload). Clients with a serious finding are left out and listed
on standard error, and so are `anonymous deny` and `plaintext-auth deny`
when the capture shows they would fire. Check each line before relying
on the draft.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `unauthorized-publish` | a client publishes on a topic whose writer filter does not list its address |
| bad | `plaintext-credentials` | an accepted session sent a password without TLS |
| bad | `password-guessing` | five or more refused logins from one address |
| bad | `session-takeover` | one client identifier is connected from two addresses at once, or a broker ends a session because another took its identifier |
| warn | `anonymous-session`, `auth-refused` | a broker lets a client in without a user name, or refuses logins |
| warn | `wildcard-subscribe` | a subscription to `#`, `+/#` or all of `$SYS` |
| warn | `outside-client`, `unknown-broker` | a client from outside the networks, or a broker the policy does not list |
| warn | `unexpected-retain` | a retained message on a topic the policy does not allow it |
| warn | `publish-flood`, `oversized-payload` | more publishes a second than allowed, or a payload larger than allowed |
| warn | `qos-unfinished` | QoS 1 or 2 messages left unacknowledged when a session ended |
| warn | `keepalive-missed` | a client went silent for more than one and a half keep alives before its session ended |
| warn | `malformed` | a stream that started as MQTT and then could not be read |
| info | `subscribe-refused`, `old-protocol`, `no-keepalive` | refused subscriptions, MQTT 3.1, or keep alive turned off |

`hivemoth checks` lists them with what each means and what to do.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet with VLAN tags,
Linux cooked (v1 and v2), BSD loopback and raw IPv4 and IPv6. IPv6
extension headers are walked; fragments are counted and skipped.

### Container

```sh
docker build -t hivemoth .
docker run --rm -p 127.0.0.1:8768:8768 -e HIVEMOTH_TOKEN=change-me hivemoth
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

hivemoth sees what the capture saw. A session that began before the
capture is not followed, MQTT inside TLS or over WebSockets is not read,
and MQTT-SN over UDP is out of scope. A client identifier is whatever the
client said: two devices that share one look like one client, which is
also how a takeover looks. Delivered messages are only seen when the
capture sees the broker's side. Without a policy, anyone may write
anywhere and the networks are guessed from the clients.

## Security note

hivemoth reads untrusted files: every length is checked before use, a
large PUBLISH is read from its head and the rest skipped, a direction keeps
at most 64 segments waiting for a gap, and connections, sessions, topics,
findings and packets kept per session are all bounded, so a flood or a
fuzzer cannot exhaust memory. Passwords are never kept or shown; only the
first 160 bytes of 8 recent messages a topic are. Topic names, client
identifiers and payloads come from the network and are always shown as
text. The panel listens on loopback by default; any other address needs
`-listen-any` and a token. Uploads are size-limited and can be turned off
with `-max-upload 0`. The demo uses only documentation addresses
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). See
[SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
