package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
	"github.com/cabmorris/hallmonitor/internal/verify"
)

const agent = "https://agent.example/keys"

func command(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(context.Background(), args, &out, io.Discard)
	return out.String(), err
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := command(t, args...)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out
}

// setup makes a key and a verifier that knows it only through the output of
// the directory command.
func setup(t *testing.T, alg string) (keyFile string, v *verify.Verifier) {
	t.Helper()
	keyFile = filepath.Join(t.TempDir(), "key.pem")
	id := strings.TrimSpace(mustRun(t, "keygen", "-alg", alg, "-out", keyFile))
	jwks := mustRun(t, "directory", "-key", keyFile)
	if !strings.Contains(jwks, id) {
		t.Fatalf("directory %s does not contain key %s", jwks, id)
	}
	keys := verify.StaticKeys{}
	for _, parse := range []func(string) (canon.URL, error){canon.Dictionary, canon.Legacy} {
		for _, raw := range []string{agent, "https://agent.example"} {
			u, err := parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := keys.Add(u, []byte(jwks)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return keyFile, verify.New(verify.Config{Keys: keys})
}

func parseHeaders(t *testing.T, out string) http.Header {
	t.Helper()
	h, err := textproto.NewReader(bufio.NewReader(strings.NewReader(out + "\n"))).ReadMIMEHeader()
	if err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	return http.Header(h)
}

func TestRoundTrip(t *testing.T) {
	const target = "https://Site.example:443/a%20b?q=x+y"
	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			t.Parallel()
			keyFile, v := setup(t, alg)
			for name, flags := range map[string][]string{
				"plain":         nil,
				"label":         {"-label", "my-agent"},
				"legacy":        {"-legacy"},
				"legacy origin": {"-legacy", "-agent", "https://agent.example"},
				"covered": {"-method", "POST", "-H", "X-Note: a,  b", "-H", "Content-Type: text/plain",
					"-cover", "@method", "-cover", "@target-uri", "-cover", "x-note", "-cover", `"@query-param";name="q"`},
			} {
				out := mustRun(t, append(append([]string{"sign", "-key", keyFile, "-agent", agent}, flags...), target)...)
				method := "GET"
				if name == "covered" {
					method = "POST"
				}
				m := sigbase.Message{Header: parseHeaders(t, out), Method: method, Scheme: "https", Authority: "site.example",
					Path: "/a%20b", Query: "q=x+y", HasQuery: true}
				if r := v.Verify(context.Background(), &m); !r.Verified {
					t.Errorf("%s: got %+v\n%s", name, r, out)
				}
				m.Authority = "other.example"
				if r := v.Verify(context.Background(), &m); r.Reason != verify.BadSignature {
					t.Errorf("%s at another authority: got %+v", name, r)
				}
			}
		})
	}
}

func TestSend(t *testing.T) {
	keyFile, v := setup(t, algEd25519)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		m := sigbase.FromRequest(r, "http", sigbase.NormalizeAuthority(r.Host, "http"))
		res := v.Verify(r.Context(), &m)
		w.Header().Set("X-Host", r.Host)
		if res.Verified {
			io.WriteString(w, "verified "+res.Agent.ID)
		} else {
			io.WriteString(w, string(res.Reason))
		}
	}))
	defer srv.Close()

	args := []string{"send", "-key", keyFile, "-agent", agent, "-cover", "@path", "-cover", "@query"}
	if out := mustRun(t, append(args, srv.URL+"/p?a=1")...); !strings.Contains(out, "200 OK") || !strings.HasSuffix(out, "verified "+agent) {
		t.Errorf("got %s", out)
	}
	if out := mustRun(t, append(args, "-H", "Host: Named.example", srv.URL)...); !strings.Contains(out, "X-Host: Named.example") || !strings.HasSuffix(out, "verified "+agent) {
		t.Errorf("with a Host header: got %s", out)
	}
	if out := mustRun(t, append(args, srv.URL+"/redirect")...); !strings.Contains(out, "302 Found") {
		t.Errorf("a redirect must not be followed: got %s", out)
	}
}

func TestKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	mustRun(t, "keygen", "-out", path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode is %v, want 0600", info.Mode().Perm())
	}
	if _, err := command(t, "keygen", "-out", path); err == nil {
		t.Error("keygen overwrote a key")
	}
}

func TestErrors(t *testing.T) {
	keyFile, _ := setup(t, algEd25519)
	junk := filepath.Join(t.TempDir(), "junk")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	signArgs := func(extra ...string) []string {
		return append([]string{"sign", "-key", keyFile, "-agent", agent}, extra...)
	}
	for name, args := range map[string][]string{
		"no command":         {},
		"unknown command":    {"what"},
		"unknown algorithm":  {"keygen", "-alg", "hmac-sha256", "-out", filepath.Join(t.TempDir(), "k")},
		"no key":             {"sign", "-agent", agent, "https://a.example"},
		"junk key":           {"directory", "-key", junk},
		"no URL":             signArgs(),
		"relative URL":       signArgs("/path"),
		"http agent":         {"sign", "-key", keyFile, "-agent", "http://a.example", "https://b.example"},
		"zero validity":      signArgs("-validity", "0s", "https://a.example"),
		"absent component":   signArgs("-cover", "x-gone", "https://a.example"),
		"unknown component":  signArgs("-cover", "@new", "https://a.example"),
		"injected component": signArgs("-cover", `"x");created=1, y=("z"`, "https://a.example"),
		"bad label":          signArgs("-label", `A b`, "https://a.example"),
		"bad header":         signArgs("-H", "no colon", "https://a.example"),
		"signature header":   signArgs("-H", "Signature: x=:aGk=:", "https://a.example"),
	} {
		if out, err := command(t, args...); err == nil {
			t.Errorf("%s: no error, output %q", name, out)
		}
	}
}
