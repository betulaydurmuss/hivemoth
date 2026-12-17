package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/hivemoth/internal/capture"
	"github.com/betulaydurmuss/hivemoth/internal/demo"
	"github.com/betulaydurmuss/hivemoth/internal/hive"
	"github.com/betulaydurmuss/hivemoth/internal/policy"
	"github.com/betulaydurmuss/hivemoth/internal/report"
)

func init() {
	register(command{"audit", "check the MQTT in captures, against a policy if given", auditCmd})
	register(command{"sessions", "list the MQTT sessions with client, broker and how they ended", sessionsCmd})
	register(command{"session", "show one session: its settings, subscriptions and packets", sessionCmd})
	register(command{"topics", "list the topics with their rates, QoS, retained messages and writers", topicsCmd})
	register(command{"topic", "show one topic: who wrote it, who read it and recent messages", topicCmd})
	register(command{"clients", "list the clients by identifier with what they sent", clientsCmd})
	register(command{"client", "show one client: its addresses, topics, sessions and findings", clientCmd})
	register(command{"brokers", "list the brokers, plain and TLS", brokersCmd})
	register(command{"broker", "show one broker: its clients, sessions and findings", brokerCmd})
	register(command{"learn", "write a policy from a capture of a healthy network", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings hivemoth can raise", checksCmd})
}

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, opt hive.Options, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), opt)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	before := c.Info().Frames
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	policy *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{policy: fs.String("policy", "", "policy file naming the networks, brokers and writers allowed")}
}

func (cf captureFlags) open(args []string, stderr io.Writer) (*capture.Capture, *policy.Policy, error) {
	p, err := loadPolicy(*cf.policy)
	if err != nil {
		return nil, nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, nil, err
	}
	c, err := load(context.Background(), names, hive.Options{Policy: p}, os.Stdin)
	if err != nil {
		return nil, nil, err
	}
	in := c.Info()
	if in.Error != "" {
		fmt.Fprintf(stderr, "hivemoth: stopped early: %s\n", in.Error)
	}
	if s := c.View().Summary; in.Frames > 0 && s.Sessions == 0 && s.TLSSessions == 0 {
		fmt.Fprintln(stderr, "hivemoth: no MQTT session in the capture: capture from before clients connect, with a filter such as \"tcp port 1883 or tcp port 8883\"")
	}
	return c, p, nil
}

// files checks that a command was given capture files.
func files(fs *flag.FlagSet) error {
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	return nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as hivemoth checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != hive.Warn && *failOn != hive.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, p, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	v := c.View()
	pol := ""
	if p != nil {
		pol = p.Source
	}
	if err := report.Audit(stdout, v, pol, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

// listCmd is a command that lists one part of the view.
func listCmd(name string, write func(io.Writer, capture.View, string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, "capture.pcap[ng]...")
		cf := addCaptureFlags(fs)
		format := fs.String("format", "table", "output: table, json or markdown")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if err := files(fs); err != nil {
			return err
		}
		c, _, err := cf.open(fs.Args(), stderr)
		if err != nil {
			return err
		}
		return write(stdout, c.View(), *format)
	}
}

var (
	sessionsCmd = listCmd("sessions", func(w io.Writer, v capture.View, f string) error { return report.Sessions(w, v.Sessions, f) })
	topicsCmd   = listCmd("topics", func(w io.Writer, v capture.View, f string) error { return report.Topics(w, v.Topics, f) })
	clientsCmd  = listCmd("clients", func(w io.Writer, v capture.View, f string) error { return report.Clients(w, v.Clients, f) })
	brokersCmd  = listCmd("brokers", func(w io.Writer, v capture.View, f string) error { return report.Brokers(w, v.Brokers, f) })
)

// detailCmd is a command that shows one thing of a capture, named by a
// flag.
func detailCmd(name, flagName, flagHelp string, show func(c *capture.Capture, key string, w io.Writer, format string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, "-"+flagName+" "+flagName+" capture.pcap[ng]...")
		cf := addCaptureFlags(fs)
		key := fs.String(flagName, "", flagHelp)
		format := fs.String("format", "table", "output: table, json or markdown")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 || *key == "" {
			fs.Usage()
			return errUsage
		}
		c, _, err := cf.open(fs.Args(), stderr)
		if err != nil {
			return err
		}
		return show(c, *key, stdout, *format)
	}
}

var (
	sessionCmd = detailCmd("session", "id", "session, as sessions lists it (s1, s2...)", func(c *capture.Capture, id string, w io.Writer, f string) error {
		d, ok := c.Session(id)
		if !ok {
			return errors.New("no session with that name; run sessions to list them")
		}
		return report.SessionDetail(w, d, f)
	})
	topicCmd = detailCmd("topic", "name", "topic name, such as site/hall1/temp", func(c *capture.Capture, name string, w io.Writer, f string) error {
		d, ok := c.Topic(name)
		if !ok {
			return errors.New("nothing was published on that topic; run topics to list them")
		}
		return report.TopicDetail(w, d, f)
	})
	clientCmd = detailCmd("client", "id", "client identifier, or the address of a client that sent an empty one", func(c *capture.Capture, id string, w io.Writer, f string) error {
		d, ok := c.Client(id)
		if !ok {
			return errors.New("no client with that identifier; run clients to list them")
		}
		return report.ClientDetail(w, d, f)
	})
	brokerCmd = detailCmd("broker", "addr", "address and port of the broker, such as 192.0.2.10:1883", func(c *capture.Capture, addr string, w io.Writer, f string) error {
		a, err := netip.ParseAddrPort(addr)
		if err != nil {
			return fmt.Errorf("-addr: %w", err)
		}
		d, ok := c.Broker(a)
		if !ok {
			return errors.New("no MQTT to that address and port; run brokers to list them")
		}
		return report.BrokerDetail(w, d, f)
	})
)

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, "capture.pcap[ng]...")
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	c, err := load(context.Background(), names, hive.Options{}, os.Stdin)
	if err != nil {
		return err
	}
	d := c.Learn()
	for _, s := range d.Skipped {
		fmt.Fprintf(stderr, "hivemoth: left out %s: %s\n", s.What, s.Why)
	}
	p := d.Policy
	if len(p.Brokers) == 0 {
		return errors.New("no broker accepted a client in this capture: nothing to learn")
	}
	text := d.Text(c.Info().Name)
	if *out == "" {
		_, err := io.WriteString(stdout, text)
		return err
	}
	if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s and %s to %s\n", count(len(p.Brokers), "broker"), count(len(p.Writers), "writer"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as hivemoth reads it")
	example := fs.Bool("example", false, "print the policy of the demo capture as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		l := p.Limits()
		allow := func(b bool) string {
			if b {
				return "allowed"
			}
			return "flagged"
		}
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s, %s; anonymous sessions %s, passwords without TLS %s; at most %d publishes a second and %s a payload.",
			p.Source, count(len(p.Networks), "network"), count(len(p.Brokers), "broker"), count(len(p.Writers), "writer"),
			allow(l.AllowAnonymous), allow(l.AllowPlaintextAuth), l.MaxRate, policy.SizeText(l.MaxPayload)))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
