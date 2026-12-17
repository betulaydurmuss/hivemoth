// Package report writes what the analysis found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/hivemoth/internal/capture"
	"github.com/betulaydurmuss/hivemoth/internal/hive"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", hive.Info, hive.Warn, hive.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && hive.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see hivemoth checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []hive.Finding, o Options) []hive.Finding {
	out := []hive.Finding{}
	for _, f := range fs {
		if o.Level != "" && hive.Rank(f.Level) < hive.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info   `json:"info"`
			Summary  hive.Summary   `json:"summary"`
			Findings []hive.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), fmt.Sprint(f.Count), clockTime(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about, with its kind.
func subject(f hive.Finding) string { return f.Kind + " " + f.Subject }

// Worst is the worst level among a summary's findings, or "".
func Worst(s hive.Summary) string {
	switch {
	case s.Bad > 0:
		return hive.Bad
	case s.Warn > 0:
		return hive.Warn
	case s.Info > 0:
		return hive.Info
	}
	return ""
}

// Verdict sums up a summary in a few words.
func Verdict(s hive.Summary) string {
	switch Worst(s) {
	case hive.Bad:
		return "open to misuse or under attack"
	case hive.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, orDash(v.Info.Link), plural(v.Info.Frames, "frame"),
		Dur(time.Duration(v.Summary.Duration*float64(time.Second))), pol, Verdict(v.Summary))
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s (%d accepted, %d refused) from %s to %s, %s over TLS; %s, %s published, %s delivered, %s retained",
		plural(s.Sessions, "session"), s.Accepted, s.Refused, plural(s.Clients, "client"), plural(s.Brokers, "broker"), plural(s.TLSSessions, "session"),
		plural(s.Topics, "topic"), plural(s.Published, "message"), plural(s.Delivered, "message"), plural(s.Retained, "message"))
	var vs []string
	for _, v := range sortedKeys(s.Versions) {
		vs = append(vs, fmt.Sprintf("%s %d", v, s.Versions[v]))
	}
	if len(vs) > 0 {
		line += "\nMQTT " + strings.Join(vs, ", ")
	}
	if s.Malformed > 0 {
		line += fmt.Sprintf("; %d unreadable", s.Malformed)
	}
	if s.Dropped > 0 {
		line += fmt.Sprintf("; %d over the limits", s.Dropped)
	}
	if len(s.Networks) > 0 {
		line += "\nnetwork " + strings.Join(s.Networks, ", ")
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info)
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []hive.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# MQTT audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Brokers) > 0 {
		b.WriteString("\n## Brokers\n\n")
		if err := table(&b, true, brokerHead, brokerRows(v.Brokers)); err != nil {
			return err
		}
	}
	if len(v.Clients) > 0 {
		b.WriteString("\n## Clients\n\n")
		if err := table(&b, true, clientHead, clientRows(v.Clients)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := hive.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clockTime(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

// list joins at most n items and counts the rest.
func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" +%d", len(xs)-n)
}

// rows writes a list in the given format.
func rows(w io.Writer, format string, v any, head []string, r [][]string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, head, r))
}

func secs(s float64) string {
	if s == 0 {
		return "-"
	}
	return Dur(time.Duration(s * float64(time.Second)))
}

// size writes a byte count for reading.
func size(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

var sessionHead = []string{"Session", "Client", "From", "Broker", "Version", "State", "Ended", "Pub", "Recv", "Worst"}

func sessionRows(ss []hive.Session) [][]string {
	out := make([][]string, 0, len(ss))
	for _, s := range ss {
		state := s.State
		if s.Reason != "" {
			state += " (" + s.Reason + ")"
		}
		out = append(out, []string{s.ID, s.Client, s.Addr, s.Broker, s.Version, state, s.Ended, fmt.Sprint(s.Published), fmt.Sprint(s.Delivered), orDash(s.Worst)})
	}
	return out
}

// Sessions writes one line per MQTT session.
func Sessions(w io.Writer, ss []hive.Session, format string) error {
	return rows(w, format, ss, sessionHead, sessionRows(ss))
}

var topicHead = []string{"Topic", "Published", "Delivered", "QoS 0/1/2", "Retained", "Size", "Peak/s", "Writers", "Readers", "Worst"}

func topicRows(ts []hive.Topic) [][]string {
	out := make([][]string, 0, len(ts))
	for _, t := range ts {
		sz := "-"
		if t.Published > 0 {
			sz = size(t.AvgSize)
			if t.MaxSize != t.AvgSize {
				sz += " (max " + size(t.MaxSize) + ")"
			}
		}
		out = append(out, []string{t.Name, fmt.Sprint(t.Published), fmt.Sprint(t.Delivered), fmt.Sprintf("%d/%d/%d", t.QoS[0], t.QoS[1], t.QoS[2]),
			fmt.Sprint(t.Retained), sz, fmt.Sprint(t.Peak), orDash(list(t.Writers, 2)), orDash(list(t.Readers, 2)), orDash(t.Worst)})
	}
	return out
}

// Topics writes one line per topic.
func Topics(w io.Writer, ts []hive.Topic, format string) error {
	return rows(w, format, ts, topicHead, topicRows(ts))
}

var clientHead = []string{"Client", "Addresses", "User", "Version", "Sessions", "Refused", "Published", "Received", "Topics", "Worst"}

func clientRows(cs []hive.Client) [][]string {
	out := make([][]string, 0, len(cs))
	for _, c := range cs {
		addrs := list(c.Addrs, 2)
		if !c.Local {
			addrs += " (outside)"
		}
		out = append(out, []string{c.ID, addrs, orDash(list(c.Usernames, 2)), strings.Join(c.Versions, ", "), fmt.Sprint(c.Sessions), fmt.Sprint(c.Refused),
			fmt.Sprint(c.Published), fmt.Sprint(c.Delivered), fmt.Sprint(c.Topics), orDash(c.Worst)})
	}
	return out
}

// Clients writes one line per client.
func Clients(w io.Writer, cs []hive.Client, format string) error {
	return rows(w, format, cs, clientHead, clientRows(cs))
}

var brokerHead = []string{"Broker", "Transport", "Policy", "Sessions", "Refused", "Clients", "Versions", "Published", "Delivered", "Worst"}

func brokerRows(bs []hive.Broker) [][]string {
	out := make([][]string, 0, len(bs))
	for _, b := range bs {
		addr := b.Addr
		if !b.Local {
			addr += " (outside)"
		}
		tr, sessions := "plain", fmt.Sprint(b.Sessions)
		if b.TLS {
			tr, sessions = "TLS", fmt.Sprint(b.TLSSessions)
		}
		known := "listed"
		if !b.Known {
			known = "not listed"
		}
		out = append(out, []string{addr, tr, known, sessions, fmt.Sprint(b.Refused), fmt.Sprint(b.Clients), orDash(strings.Join(b.Versions, ", ")),
			fmt.Sprint(b.Published), fmt.Sprint(b.Delivered), orDash(b.Worst)})
	}
	return out
}

// Brokers writes one line per broker.
func Brokers(w io.Writer, bs []hive.Broker, format string) error {
	return rows(w, format, bs, brokerHead, brokerRows(bs))
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, hive.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range hive.Checks {
			pol := ""
			if c.Policy {
				pol = ", needs a policy"
			}
			fmt.Fprintf(&b, "## %s (%s%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, pol, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	out := make([][]string, 0, len(hive.Checks))
	for _, c := range hive.Checks {
		pol := ""
		if c.Policy {
			pol = "policy"
		}
		out = append(out, []string{c.Level, c.Code, c.Title, pol})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title", "needs"}, out))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "y") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clockTime writes a time of day, or a dash for none.
func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
