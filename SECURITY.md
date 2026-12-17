# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/hivemoth/security/advisories/new)
rather than a public issue.

## What hivemoth touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `audit -`, and files uploaded through the panel.
  It never opens a raw socket, never connects to a broker and never sends a
  packet. It writes nothing except the files `hivemoth demo` and
  `hivemoth learn -o` are asked to create.
- It never decrypts anything. Sessions on a TLS port are counted for their
  broker and otherwise left alone.
- Capture files are untrusted input, and scanners, fuzzers and malware are
  exactly what they record. Every length is checked before it is used: a
  pcap record larger than 256 KiB, an IP header that claims more than the
  frame holds, a TCP header longer than the segment, a remaining length of
  more than four bytes, or a string, property or filter whose length runs
  past its packet stops that packet, never a large allocation or a panic.
  A packet over 256 KiB is read from its first 70 KiB and the rest of it
  skipped. The decoders are covered by tests with cut and malformed
  packets.
- Passwords are never kept. A CONNECT's password is only noted as present,
  and no report, API answer or page shows it. Of payloads, each topic keeps
  the first 160 bytes of its last 8 messages and nothing more.
- Each direction of a connection holds at most 64 segments waiting for a
  gap; past that the direction is given up.
- Fragments are counted and skipped, not reassembled.
- Memory is bounded per capture: at most 65 536 connections, 20 000
  sessions, 10 000 topics, 2 048 findings and 400 packets kept per session.
  Beyond that, what arrives is counted, not stored, so a flood cannot
  exhaust memory.
- Policy files are parsed strictly; a bad line is reported with its file
  and line number and nothing is loaded. A line is at most 64 KiB.

## The panel

- A capture shows every client, its user name, the topics it writes and
  the first bytes of what it says. The panel listens on `127.0.0.1:8768`.
  An address outside loopback needs `-listen-any`, and then also a token
  (`-token` or `$HIVEMOTH_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The policy check takes at most 64 KiB.
- Client identifiers, user names, topic names and payloads come from the
  network and may hold anything. They are shown as text, never as HTML;
  the pages are served under a strict content security policy: scripts and
  styles come from the binary itself, nothing inline, no third-party hosts.
