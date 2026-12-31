package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cabmorris/hallmonitor"
)

var seed = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

// start runs the demo as a local run does, with an http BASE_URL.
func start(t *testing.T) (base string) {
	t.Helper()
	base, _ = startSite(t)
	return base
}

func startSite(t *testing.T) (base string, s *site) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base = "http://" + l.Addr().String()
	_, port, _ := net.SplitHostPort(l.Addr().String()) // another origin for the same server
	s, err = newSite(base, "http://localhost:"+port, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: s.handler()}}
	srv.Start()
	t.Cleanup(func() { srv.Close(); s.close() })
	return base, s
}

func call(t *testing.T, method, url string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestPanels(t *testing.T) {
	base := start(t)
	agentURL := "https" + strings.TrimPrefix(base, "http") + directoryPath
	for _, tt := range []struct{ method, path, status, reason, agent, claimed string }{
		{"GET", "/identify", "unknown", "", "", ""},
		{"POST", "/demo/signed", "verified", "", agentURL, ""},
		{"POST", "/demo/tampered", "unverified", "bad_signature", "", agentURL},
	} {
		resp, body := call(t, tt.method, base+tt.path)
		var got hallmonitor.Result
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("%s: %v: %s", tt.path, err, body)
		}
		if resp.StatusCode != 200 || got.Status.String() != tt.status || got.Reason != tt.reason ||
			agentID(got.Agent) != tt.agent || agentID(got.Claimed) != tt.claimed {
			t.Errorf("%s: got %d %s", tt.path, resp.StatusCode, body)
		}
	}
}

func agentID(a *hallmonitor.Agent) string {
	if a == nil {
		return ""
	}
	return a.ID
}

// Unlisted agents and bad input are reported, never rejected.
func TestIdentifyNeverRejects(t *testing.T) {
	base := start(t)
	req, _ := http.NewRequest("GET", base+"/identify", nil)
	req.Header.Set("Signature-Input", `x=("@authority");tag="web-bot-auth"`)
	req.Header.Set("Signature", "junk(")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got hallmonitor.Result
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || resp.StatusCode != 200 || got.Status != hallmonitor.Unverified || got.Agent != nil || got.Claimed != nil {
		t.Errorf("got %d %+v, %v", resp.StatusCode, got, err)
	}
}

func TestPageAndRoutes(t *testing.T) {
	base := start(t)
	resp, body := call(t, "GET", base+"/")
	if resp.StatusCode != 200 || !strings.Contains(body, "curl "+base+"/identify") || !strings.Contains(body, "chatgpt.com") || !strings.Contains(body, "muse.ai") {
		t.Errorf("page: got %d", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("got policy %q", csp)
	}
	resp, body = call(t, "GET", base+directoryPath)
	if resp.Header.Get("Content-Type") != directoryMediaType || resp.Header.Get("Cache-Control") != "max-age=3600" ||
		resp.Header.Get("Signature") == "" || !strings.Contains(body, `"kty":"OKP"`) {
		t.Errorf("directory: got %v %s", resp.Header, body)
	}
	for path, want := range map[string]int{"/health": 200, "/style.css": 200, "/app.js": 200, "/live.js": 200, "/web/visit.html": 404, "/live": 405, "/web/agents.json": 404, "/other": 404, "/demo/signed": 405} {
		if resp, _ := call(t, "GET", base+path); resp.StatusCode != want {
			t.Errorf("%s: got %d, want %d", path, resp.StatusCode, want)
		}
	}
}

// An agent that only gives its name is a claim. Local runs do not check addresses.
func TestNamedAgent(t *testing.T) {
	base := start(t)
	link := base + "/t/" + startTest(t, base, "star").Code
	for path, want := range map[string]string{base + "/identify": `"id": "openai.com/ChatGPT-User"`, link: "You say you are ChatGPT-User, but that is not proven"} {
		req, _ := http.NewRequest("GET", path, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0; compatible; ChatGPT-User/1.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body), want) || !strings.Contains(string(body), "address_not_checked") {
			t.Errorf("%s: got %s", path, body)
		}
	}
}

// The page lists every agent, whether it signs or not.
func TestKnownAgents(t *testing.T) {
	_, body := call(t, "GET", start(t)+"/")
	for _, want := range []string{
		"Addresses at <code>openai.com</code>",
		"Keys at <code>agent.bot.goog</code><br>Addresses at <code>developers.google.com</code>",
		"<td>Bytespider</td><td>ByteDance</td><td>Nothing yet",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q", want)
		}
	}
}

func TestConfiguration(t *testing.T) {
	for name, tt := range map[string][3]string{
		"https without a seed": {"https://demo.example", "", ""},
		"short seed":           {"https://demo.example", "c2hvcnQ=", ""},
		"bad base64":           {"https://demo.example", "?", ""},
		"no scheme":            {"demo.example", seed, ""},
		"path":                 {"https://demo.example/x", seed, ""},
		"same collector":       {"https://demo.example", seed, "https://DEMO.example"},
		"http collector":       {"https://demo.example", seed, "http://other.example"},
		"collector path":       {"https://demo.example", seed, "https://other.example/x"},
	} {
		if _, err := newSite(tt[0], tt[2], tt[1]); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	a, err := newAgent(seed, "demo.example")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newAgent(seed+"\n", "demo.example")
	if b == nil || a.keyID != b.keyID || a.url != "https://demo.example"+directoryPath {
		t.Error("the same seed gave another agent")
	}
}
