// Command attendance maintains the registry in yearbook/.
//
//	attendance probe [-in file] [domain ...]
//	    Request the well-known key directory of each domain, and print the ones
//	    that have usable keys. It changes nothing.
//	attendance add -name N -operator O -source S -evidence URL <agent-url>
//	    Fetch an agent's directory and add it to the registry.
//	attendance name -user-agent T -addresses URL|-sail URL <agent-url>
//	    Record that an agent in the registry also names itself T in User-Agent,
//	    and publishes its addresses at URL.
//	attendance name -user-agent T [-addresses URL|-sail URL] -name N -operator O -source S -evidence URL <domain>
//	    Add an agent that publishes no keys. Its ID is the domain, "/" and T.
//	    Without -addresses or -sail, it can only be a claim. -sail is for an
//	    operator that has a SAIL file, which must name T.
//	attendance refresh
//	    Fetch every agent's directory and record new and removed keys. Fetch
//	    every address list too, and report the ones that fail.
//	attendance check [-base old.json]
//	    Validate the registry. With -base, also check that history was only
//	    appended to, and fetch each new submission, whose directory must be
//	    signed by all of its keys. It fetches each new or changed address list,
//	    and prints it for review: a wrong list proves the wrong sender. A list
//	    outside the operator's domain must be on the evidence page.
//
// Every fetch goes to the agent's own URL, through the same guard as the
// library's. add records what a person read on the operator's site: do not copy
// names or URLs from another list.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/directory"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/yearbook"
)

const (
	workers       = 16
	maxCandidates = 10_000
)

type app struct {
	fetch          func(context.Context, canon.URL) (*directory.Response, error)
	fetchList      func(context.Context, string) (directory.Addresses, error)
	fetchPage      func(context.Context, string) ([]byte, error)
	now            func() time.Time
	stdin          io.Reader
	stdout, stderr io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	a := &app{directory.Fetch, directory.FetchAddresses, directory.FetchPage, time.Now, os.Stdin, os.Stdout, os.Stderr}
	if err := a.run(ctx, os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "attendance:", err)
		}
		os.Exit(1)
	}
}

func (a *app) run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: attendance probe|add|name|refresh|check [flags]")
	}
	fs := flag.NewFlagSet("attendance "+args[0], flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	dir := fs.String("dir", "yearbook", "registry directory")
	switch args[0] {
	case "probe":
		in := fs.String("in", "", "file with one domain per line, or - for standard input")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return a.probe(ctx, *in, fs.Args())
	case "add":
		var e yearbook.Agent
		fs.StringVar(&e.Name, "name", "", "the agent's name, as the operator writes it")
		fs.StringVar(&e.Operator, "operator", "", "the operator's name, as the operator writes it")
		fs.StringVar(&e.Source, "source", "", "operator-doc, probe, submission or observed")
		fs.StringVar(&e.Evidence, "evidence", "", "the operator's page that documents the agent, or its directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("add takes one agent URL, after the flags")
		}
		e.URL = fs.Arg(0)
		return a.add(ctx, *dir, e)
	case "name":
		var e yearbook.NamedAgent
		fs.StringVar(&e.UserAgent, "user-agent", "", "the product token in the agent's User-Agent, such as ExampleBot")
		fs.StringVar(&e.Addresses, "addresses", "", "the URL of the operator's address list for this agent, if there is one")
		fs.StringVar(&e.SAIL, "sail", "", "the URL of the operator's SAIL file, if there is one")
		fs.StringVar(&e.Name, "name", "", "the agent's name, for an agent that publishes no keys")
		fs.StringVar(&e.Operator, "operator", "", "the operator's name, for an agent that publishes no keys")
		fs.StringVar(&e.Source, "source", "", "operator-doc, submission or observed, for an agent that publishes no keys")
		fs.StringVar(&e.Evidence, "evidence", "", "the operator's page that gives the User-Agent and the list, for an agent that publishes no keys")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("name takes one agent URL or domain, after the flags")
		}
		return a.name(ctx, *dir, fs.Arg(0), e)
	case "refresh":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return a.refresh(ctx, *dir)
	case "check":
		base := fs.String("base", "", "earlier agents.json to compare with")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return a.check(ctx, *dir, *base)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// result is the outcome of one fetch.
type result struct {
	keys   []string // thumbprints of usable keys
	proven bool     // every usable key signed the response
	err    error
}

// fetchAll fetches urls at the same time and returns results in the same order.
func (a *app) fetchAll(ctx context.Context, urls []canon.URL) []result {
	out := make([]result, len(urls))
	work := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(urls)) {
		wg.Go(func() {
			for i := range work {
				out[i] = a.fetchOne(ctx, urls[i])
			}
		})
	}
	for i := range urls {
		work <- i
	}
	close(work)
	wg.Wait()
	return out
}

func (a *app) fetchOne(ctx context.Context, u canon.URL) result {
	resp, err := a.fetch(ctx, u)
	if err != nil {
		return result{err: err}
	}
	r := result{proven: true}
	for _, k := range resp.Keys {
		if k.Type != jwk.Unsupported {
			r.keys = append(r.keys, k.Thumbprint)
			r.proven = r.proven && resp.Proven[k.Thumbprint]
		}
	}
	if len(r.keys) == 0 {
		return result{err: errors.New("no usable keys")}
	}
	return r
}

func (a *app) probe(ctx context.Context, in string, domains []string) error {
	if in != "" {
		r := a.stdin
		if in != "-" {
			f, err := os.Open(in)
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		}
		s := bufio.NewScanner(r)
		for s.Scan() {
			line, _, _ := strings.Cut(s.Text(), "#")
			if line = strings.TrimSpace(line); line != "" {
				domains = append(domains, line)
			}
		}
		if err := s.Err(); err != nil {
			return err
		}
	}
	var urls []canon.URL
	seen := map[string]bool{}
	for _, d := range domains {
		u, err := canon.Parse("https://" + d)
		if err != nil || strings.ContainsAny(d, "/?") {
			return fmt.Errorf("%q is not a domain", d)
		}
		if !seen[u.ID] {
			seen[u.ID] = true
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 || len(urls) > maxCandidates {
		return fmt.Errorf("want 1 to %d domains, got %d", maxCandidates, len(urls))
	}
	found := 0
	for i, r := range a.fetchAll(ctx, urls) {
		if r.err != nil {
			continue
		}
		found++
		fmt.Fprintf(a.stdout, "%s keys=%d signed=%t\n", urls[i].ID, len(r.keys), r.proven)
	}
	fmt.Fprintf(a.stderr, "%d of %d domains have a key directory\n", found, len(urls))
	return ctx.Err()
}

func load(path string) (*yearbook.File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return yearbook.Parse(data)
}

// save validates f and writes both files.
func save(dir string, f *yearbook.File) error {
	data, err := f.Marshal()
	if err != nil {
		return err
	}
	if _, err := yearbook.Parse(data); err != nil {
		return err
	}
	if err := write(filepath.Join(dir, "agents.json"), data); err != nil {
		return err
	}
	return write(filepath.Join(dir, "agents.txt"), f.List())
}

// write replaces a file in one step.
func write(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *app) add(ctx context.Context, dir string, e yearbook.Agent) error {
	f, err := load(filepath.Join(dir, "agents.json"))
	if err != nil {
		return err
	}
	u, err := canon.Parse(e.URL)
	if err != nil || u.Key != u.ID {
		return errors.New("the agent URL must be https and have no query")
	}
	e.URL = u.ID
	if f.Find(e.URL) != nil {
		return fmt.Errorf("%s is already in the registry", e.URL)
	}
	r := a.fetchOne(ctx, u)
	if r.err != nil {
		return fmt.Errorf("%s: %w", e.URL, r.err)
	}
	if e.Source == yearbook.SourceSubmission && !r.proven {
		return errUnproven
	}
	e.Record(a.now(), r.keys)
	f.Agents = append(f.Agents, e)
	if err := save(dir, f); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "added %s, %d keys\n", e.URL, len(r.keys))
	return nil
}

// name adds a User-Agent and an address list to an agent that signs, or adds an
// agent that publishes no keys.
func (a *app) name(ctx context.Context, dir, target string, e yearbook.NamedAgent) error {
	f, err := load(filepath.Join(dir, "agents.json"))
	if err != nil {
		return err
	}
	if strings.HasPrefix(target, "https://") {
		known := f.Find(target)
		if known == nil {
			return fmt.Errorf("%s is not in the registry", target)
		}
		if e.Name != "" || e.Operator != "" || e.Source != "" || e.Evidence != "" {
			return fmt.Errorf("%s is in the registry, so give only -user-agent, -addresses and -sail", target)
		}
		known.UserAgent, known.Addresses, known.SAIL = e.UserAgent, e.Addresses, e.SAIL
	} else {
		e.ID = target + "/" + e.UserAgent
		if f.FindNamed(e.ID) != nil {
			return fmt.Errorf("%s is already in the registry", e.ID)
		}
		e.FirstSeen = a.now().UTC().Format(time.DateOnly)
		f.NamedAgents = append(f.NamedAgents, e)
	}
	n := 0
	if url := e.List(); url != "" {
		if n, err = a.ranges(ctx, url, e.UserAgent); err != nil {
			return fmt.Errorf("%s: %w", url, err)
		}
	}
	if e.ID != "" {
		if err := a.checkEvidence(ctx, &e); err != nil {
			return err
		}
	}
	if err := save(dir, f); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "named %s, %d address ranges\n", e.UserAgent, n)
	return nil
}

// ranges fetches what an operator publishes, and returns how many ranges the agent
// sends from. None is an error, because then the entry proves nothing.
func (a *app) ranges(ctx context.Context, url, userAgent string) (int, error) {
	l, err := a.fetchList(ctx, url)
	if err != nil {
		return 0, err
	}
	n := l.Ranges(userAgent)
	if n == 0 {
		return 0, fmt.Errorf("it has no addresses for %s", userAgent)
	}
	return n, nil
}

// checkEvidence requires the operator's page to link to a list that is outside
// the operator's domain. Nothing else ties such a list to the operator.
func (a *app) checkEvidence(ctx context.Context, e *yearbook.NamedAgent) error {
	if !e.ListElsewhere() {
		return nil
	}
	page, err := a.fetchPage(ctx, e.Evidence)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", e.ID, e.Evidence, err)
	}
	if !bytes.Contains(page, []byte(e.Addresses)) {
		return fmt.Errorf("%s: %s does not link to %s", e.ID, e.Evidence, e.Addresses)
	}
	return nil
}

// addressLists returns the list of each User-Agent, which is empty for an agent
// that can only be a claim.
func addressLists(f *yearbook.File) map[string]string {
	out := map[string]string{}
	for _, e := range f.Agents {
		if e.UserAgent != "" {
			out[e.UserAgent] = e.List()
		}
	}
	for _, e := range f.NamedAgents {
		out[e.UserAgent] = e.List()
	}
	return out
}

var errUnproven = errors.New("the directory is not signed by every key in it (draft -01 appendix B.1)")

// refresh keeps an entry whose directory cannot be fetched. Its last_fetch
// date shows how old its keys are.
func (a *app) refresh(ctx context.Context, dir string) error {
	f, err := load(filepath.Join(dir, "agents.json"))
	if err != nil {
		return err
	}
	urls, err := agentURLs(f.Agents)
	if err != nil {
		return err
	}
	failed := 0
	for i, r := range a.fetchAll(ctx, urls) {
		e := &f.Agents[i]
		if r.err != nil {
			failed++
			fmt.Fprintf(a.stderr, "%s: %v (last fetch %s)\n", e.URL, r.err, e.LastFetch)
			continue
		}
		before := len(e.History)
		e.Record(a.now(), r.keys)
		if n := len(e.History) - before; n > 0 {
			fmt.Fprintf(a.stdout, "%s: %d key changes\n", e.URL, n)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "fetched %d of %d agents\n", len(urls)-failed, len(urls))
	lists := addressLists(f)
	for _, ua := range slices.Sorted(maps.Keys(lists)) {
		if lists[ua] == "" {
			continue
		}
		if _, err := a.ranges(ctx, lists[ua], ua); err != nil {
			fmt.Fprintf(a.stderr, "%s: %s: %v\n", ua, lists[ua], err)
		}
	}
	return save(dir, f)
}

func agentURLs(agents []yearbook.Agent) ([]canon.URL, error) {
	urls := make([]canon.URL, len(agents))
	for i := range agents {
		var err error
		if urls[i], err = canon.Parse(agents[i].URL); err != nil {
			return nil, err
		}
	}
	return urls, nil
}

func (a *app) check(ctx context.Context, dir, base string) error {
	f, err := load(filepath.Join(dir, "agents.json"))
	if err != nil {
		return err
	}
	list, err := os.ReadFile(filepath.Join(dir, "agents.txt"))
	if err != nil {
		return err
	}
	urls, err := yearbook.ParseList(list)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(urls, f.Agents, func(u string, e yearbook.Agent) bool { return u == e.URL }) {
		return errors.New("agents.txt does not match agents.json; run attendance to write both")
	}
	if base == "" {
		fmt.Fprintf(a.stdout, "%d agents, valid\n", len(f.Agents)+len(f.NamedAgents))
		return nil
	}

	old, err := load(base)
	if err != nil {
		return err
	}
	var errs []error
	for i := range old.Agents {
		o := &old.Agents[i]
		// Removing an agent is a maintainer's choice, so it is not an error.
		if e := f.Find(o.URL); e == nil {
			fmt.Fprintf(a.stdout, "removed %s\n", o.URL)
		} else if !e.Extends(o) {
			errs = append(errs, fmt.Errorf("%s: the recorded history was changed", o.URL))
		} else if e.ID != o.ID {
			errs = append(errs, fmt.Errorf("%s: the ID was changed", o.URL))
		}
	}
	for i := range old.NamedAgents {
		o := &old.NamedAgents[i]
		// An agent that now publishes keys moves to agents, and must keep its ID.
		moved := slices.ContainsFunc(f.Agents, func(e yearbook.Agent) bool { return e.ID == o.ID })
		if e := f.FindNamed(o.ID); e == nil && !moved {
			fmt.Fprintf(a.stdout, "removed %s\n", o.ID)
		} else if e != nil && e.FirstSeen != o.FirstSeen {
			errs = append(errs, fmt.Errorf("%s: first_seen was changed", o.ID))
		}
	}
	lists, before := addressLists(f), addressLists(old)
	for _, ua := range slices.Sorted(maps.Keys(lists)) {
		if old, ok := before[ua]; ok && lists[ua] == old {
			continue
		}
		if lists[ua] == "" {
			fmt.Fprintf(a.stdout, "REVIEW %s can only be a claim\n", ua)
			continue
		}
		n, err := a.ranges(ctx, lists[ua], ua)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s: %w", ua, lists[ua], err))
			continue
		}
		fmt.Fprintf(a.stdout, "REVIEW %s is proven by %d address ranges in %s\n", ua, n, lists[ua])
	}
	for i := range f.NamedAgents {
		e := &f.NamedAgents[i]
		if o := old.FindNamed(e.ID); o != nil && o.Addresses == e.Addresses && o.Evidence == e.Evidence {
			continue
		}
		if err := a.checkEvidence(ctx, e); err != nil {
			errs = append(errs, err)
		}
	}
	var submitted []yearbook.Agent
	for _, e := range f.Agents {
		if o := old.Find(e.URL); e.Source == yearbook.SourceSubmission && (o == nil || o.Source != e.Source) {
			submitted = append(submitted, e)
		}
	}
	targets, err := agentURLs(submitted)
	if err != nil {
		return err
	}
	for i, r := range a.fetchAll(ctx, targets) {
		e := submitted[i]
		slices.Sort(r.keys)
		switch {
		case r.err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", e.URL, r.err))
		case !r.proven:
			errs = append(errs, fmt.Errorf("%s: %w", e.URL, errUnproven))
		case !slices.Equal(slices.Compact(r.keys), e.Keys):
			errs = append(errs, fmt.Errorf("%s: the directory's keys are not the ones in the entry; run attendance refresh", e.URL))
		default:
			fmt.Fprintf(a.stdout, "proven %s\n", e.URL)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "%d agents, %d new submissions, valid\n", len(f.Agents)+len(f.NamedAgents), len(submitted))
	return nil
}
