package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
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
	maxReply    = 64 << 10
)

// site is the demo server.
type site struct {
	base   *url.URL
	agent  *agent
	id     *hallmonitor.Identifier
	client *http.Client
	page   []byte
}

// newSite configures the server for its public URL. With an http URL, which is
// for local runs, no key is fetched: the library fetches over https only.
func newSite(baseURL, seed string) (*site, error) {
	base, err := url.Parse(strings.TrimSuffix(baseURL, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.Path != "" || base.RawQuery != "" || base.User != nil {
		return nil, errors.New("BASE_URL must be an http or https origin")
	}
	base.Host = strings.ToLower(base.Host)
	if base.Scheme == "https" && seed == "" {
		return nil, errors.New("DEMO_AGENT_SEED is required when BASE_URL is https")
	}
	s := &site{base: base}
	if s.agent, err = newAgent(seed, base.Host); err != nil {
		return nil, err
	}
	opts := []hallmonitor.Option{
		hallmonitor.WithHostnames(base.Host),
		hallmonitor.WithFetchTimeout(3 * time.Second),
	}
	if base.Scheme == "http" {
		opts = append(opts, hallmonitor.WithStaticKeys(s.agent.url, s.agent.jwks))
	}
	if s.page, err = renderPage(base.String()); err != nil {
		return nil, err
	}
	if s.id, err = hallmonitor.New(opts...); err != nil {
		return nil, err
	}
	s.client = &http.Client{
		Timeout:       selfTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return s, nil
}

func (s *site) close() { s.id.Close() }

func (s *site) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.servePage)
	for name, contentType := range map[string]string{"style.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8"} {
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
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET "+directoryPath, s.agent.serveDirectory(s.base.Host))
	return secure(mux)
}

// secure sets headers that keep the page to its own files.
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

type result struct {
	Status string       `json:"status"`
	Method string       `json:"method"`
	Reason string       `json:"reason"`
	Agent  *resultAgent `json:"agent"` // null when the request names no agent
}

type resultAgent struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Operator string `json:"operator"`
	Listed   bool   `json:"listed"`
}

// identify reports on the caller's own request. It never rejects one.
func (s *site) identify(w http.ResponseWriter, r *http.Request) {
	res := s.id.Identify(r)
	out := result{Status: res.Status.String(), Method: res.Method, Reason: res.Reason}
	if a := res.Agent; a != nil {
		out.Agent = &resultAgent{a.ID, a.Name, a.Operator, a.Listed}
	}
	writeJSON(w, http.StatusOK, out)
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
	Agents []struct {
		URL      string `json:"url"`
		Name     string `json:"name"`
		Operator string `json:"operator"`
		Source   string `json:"source"`
		Evidence string `json:"evidence"`
	} `json:"agents"`
}

func renderPage(base string) ([]byte, error) {
	data, err := web.ReadFile("web/agents.json")
	if err != nil {
		return nil, err
	}
	var k known
	if err := json.Unmarshal(data, &k); err != nil {
		return nil, err
	}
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
	err = t.Execute(&b, map[string]any{"Base": base, "Agents": k.Agents})
	return b.Bytes(), err
}
