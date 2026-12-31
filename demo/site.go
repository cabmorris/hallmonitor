package main

import (
	"bytes"
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cabmorris/hallmonitor"
)

//go:generate cp ../yearbook/agents.json web/agents.json

//go:embed web
var web embed.FS

const (
	noteHeader  = "X-Demo-Note"
	selfTimeout = 10 * time.Second

	// cloudRun is where Cloud Run's front end connects from. It adds the client's
	// address to the end of X-Forwarded-For, and nothing else can reach the server.
	cloudRun = "169.254.0.0/16"
	maxReply = 64 << 10
)

// site is the demo server.
type site struct {
	base *url.URL
	// collector is a second origin that reaches this site, or nil.
	collector *url.URL
	agent     *agent
	monitor   *hallmonitor.Monitor
	client    *http.Client
	page      []byte

	live      *live
	visitPage *template.Template
}

// newSite configures the server for its public URL. With an http URL, which is
// for local runs, no key is fetched: the library fetches over https only.
//
// collectorURL is optional. It is a second origin that reaches the same server.
func newSite(baseURL, collectorURL, seed string) (*site, error) {
	base, err := parseOrigin(baseURL)
	if err != nil {
		return nil, fmt.Errorf("BASE_URL %w", err)
	}
	if base.Scheme == "https" && seed == "" {
		return nil, errors.New("DEMO_AGENT_SEED is required when BASE_URL is https")
	}
	s := &site{base: base, live: newLive()}
	hosts := []string{base.Host}
	if collectorURL != "" {
		if s.collector, err = parseOrigin(collectorURL); err != nil {
			return nil, fmt.Errorf("COLLECTOR_URL %w", err)
		}
		if s.collector.Scheme != base.Scheme || s.collector.Host == base.Host {
			return nil, errors.New("COLLECTOR_URL must have the scheme of BASE_URL and another host")
		}
		hosts = append(hosts, s.collector.Host)
	}
	if s.agent, err = newAgent(seed, base.Host); err != nil {
		return nil, err
	}
	opts := []hallmonitor.Option{
		hallmonitor.WithHostnames(hosts...),
		hallmonitor.WithFetchTimeout(3 * time.Second),
	}
	if base.Scheme == "http" {
		opts = append(opts, hallmonitor.WithStaticKeys(s.agent.url, s.agent.jwks))
	} else {
		// A local run has no public addresses to check.
		opts = append(opts, hallmonitor.WithPublishedAddresses(), hallmonitor.WithTrustedProxies(cloudRun))
	}
	if s.page, err = renderPage(base.String(), s.collector); err != nil {
		return nil, err
	}
	if s.visitPage, err = template.ParseFS(web, "web/visit.html"); err != nil {
		return nil, err
	}
	if s.monitor, err = hallmonitor.New(opts...); err != nil {
		return nil, err
	}
	s.client = &http.Client{
		Timeout:       selfTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return s, nil
}

func parseOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSuffix(raw, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("must be an http or https origin")
	}
	u.Host = strings.ToLower(u.Host)
	return u, nil
}

func (s *site) close() { s.monitor.Close() }

func (s *site) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.servePage)
	for name, contentType := range map[string]string{"style.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "live.js": "text/javascript; charset=utf-8"} {
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, _ *http.Request) {
			data, _ := web.ReadFile("web/" + name)
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Cache-Control", "no-cache")
			w.Write(data)
		})
	}
	mux.HandleFunc("GET /identify", s.identify)
	mux.HandleFunc("POST /demo/signed", s.send(false))
	mux.HandleFunc("POST /demo/tampered", s.send(true))
	mux.HandleFunc("POST /live", s.startTest)
	mux.HandleFunc("GET /live/{code}", s.readTest)
	mux.HandleFunc("POST /live/{code}/demo-agent", s.sendDemoAgent)
	mux.HandleFunc("GET /t/{code}", s.visitTest)
	mux.HandleFunc("POST /t/{code}", s.visitTest)
	mux.HandleFunc("GET /c/{code}/{from}/script.js", s.collect(kindScript))
	mux.HandleFunc("POST /c/{code}/{from}/data", s.collect(kindData))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET "+directoryPath, s.agent.serveDirectory(s.base.Host))
	return secure(mux)
}

// policy limits a page to its own files, and to one other origin if given.
func policy(origin string) string {
	from := strings.TrimSpace("'self' " + origin)
	return "default-src 'none'; style-src 'self'; script-src " + from + "; connect-src " + from +
		"; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

// secure sets headers that keep the page to its own files.
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy(""))
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// identify reports on the caller's own request. It never rejects one.
func (s *site) identify(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.monitor.Identify(r))
}

// send signs a request as the demo agent, sends it to this site's own /identify
// and relays the reply. With tamper, it changes a signed header on the way.
func (s *site) send(tamper bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reply, err := s.callSelf(r, tamper)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "The demo could not reach itself. Try again."})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(reply)
	}
}

func (s *site) callSelf(r *http.Request, tamper bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.base.String()+"/identify", nil)
	if err != nil {
		return nil, err
	}
	if tamper {
		req.Header.Set(noteHeader, "original")
	}
	s.agent.signRequest(req, time.Now())
	if tamper {
		req.Header.Set(noteHeader, "changed after signing")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxReply))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func (s *site) servePage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(s.page)
}

// known is the part of the registry file that the page lists.
type known struct {
	Agents []knownAgent `json:"agents"`
	Named  []knownAgent `json:"named_agents"`
}

type knownAgent struct {
	URL       string `json:"url"` // empty for an agent that does not sign
	Name      string `json:"name"`
	Operator  string `json:"operator"`
	Addresses string `json:"addresses"`
	Source    string `json:"source"`
	Evidence  string `json:"evidence"`
}

func renderPage(base string, collector *url.URL) ([]byte, error) {
	data, err := web.ReadFile("web/agents.json")
	if err != nil {
		return nil, err
	}
	var k known
	if err := json.Unmarshal(data, &k); err != nil {
		return nil, err
	}
	agents := append(k.Agents, k.Named...)
	slices.SortStableFunc(agents, func(a, b knownAgent) int {
		return cmp.Or(
			strings.Compare(strings.ToLower(a.Operator), strings.ToLower(b.Operator)),
			strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	t, err := template.New("index.html").Funcs(template.FuncMap{
		"host": func(raw string) string {
			u, err := url.Parse(raw)
			if err != nil {
				return raw
			}
			return u.Host
		},
		"source": func(s string) string {
			switch s {
			case "operator-doc":
				return "Operator's documentation"
			case "probe":
				return "Found by the crawler"
			case "submission":
				return "Sent in by the operator"
			}
			return s
		},
	}).ParseFS(web, "web/index.html")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = t.Execute(&b, map[string]any{"Base": base, "Collector": collector, "Agents": agents, "Shapes": shapes})
	return b.Bytes(), err
}
