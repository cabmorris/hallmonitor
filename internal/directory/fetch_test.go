package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
)

func TestFetch(t *testing.T) {
	k := newJWK(t)
	good := `{"keys":[` + k.jwk + `]}`
	many := `{"keys":[` + strings.TrimSuffix(strings.Repeat("{},", jwk.MaxKeys+1), ",") + `]}`
	e := newEnv(t, Config{})
	reached := false
	for name, h := range map[string]http.HandlerFunc{
		"/ok":       func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, good) },
		"/redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/target", http.StatusFound) },
		"/target":   func(w http.ResponseWriter, _ *http.Request) { reached = true; io.WriteString(w, good) },
		"/created":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(201); io.WriteString(w, good) },
		"/error":    func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"/junk":     func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>") },
		"/many":     func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, many) },
		"/large":    func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, good+strings.Repeat(" ", jwk.MaxSize)) },
		"/gzip": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, good)
		},
		"/slow": func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"keys":[`)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		},
		"/headers": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Big", strings.Repeat("x", 64<<10))
			io.WriteString(w, good)
		},
		canon.WellKnownPath: func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery == "typed" {
				w.Header().Set("Content-Type", mediaType+"; charset=utf-8")
			} else {
				w.Header().Set("Content-Type", "application/json")
			}
			io.WriteString(w, good)
		},
	} {
		e.mux.HandleFunc(name, h)
	}
	for path, ok := range map[string]bool{
		"/ok": true, "/redirect": false, "/created": false, "/error": false, "/junk": false, "/many": false,
		"/large": false, "/gzip": false, "/slow": false, "/headers": false, "/missing": false,
		canon.WellKnownPath: false, canon.WellKnownPath + "?typed": true,
	} {
		u, err := canon.Dictionary("https://a.example.com" + path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		got, err := e.d.fetcher.fetch(ctx, u)
		cancel()
		if (err == nil) != ok || (ok && len(got.keys) != 1) {
			t.Errorf("%s: got %+v, %v", path, got, err)
		}
		if path == "/slow" && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("slow body: got %v, want a timeout", err)
		}
	}
	if reached {
		t.Error("a redirect was followed")
	}
	if _, err := e.d.fetcher.fetch(context.Background(), canon.URL{Fetch: "http://a.example.com/ok"}); err == nil {
		t.Error("fetched over http")
	}
}

func TestLifetime(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(http.TimeFormat) }
	for _, tt := range []struct {
		name    string
		h       http.Header
		ttl     time.Duration
		noStore bool
	}{
		{"nothing", http.Header{}, minTTL, false},
		{"max-age", http.Header{"Cache-Control": {"public, max-age=3600"}}, time.Hour, false},
		{"case and quotes", http.Header{"Cache-Control": {`Max-Age="3600"`}}, time.Hour, false},
		{"quoted comma", http.Header{"Cache-Control": {`private="a, no-store", max-age=3600`}}, time.Hour, false},
		{"escaped quote", http.Header{"Cache-Control": {`x="a\", no-store", max-age=3600`}}, time.Hour, false},
		{"smallest max-age", http.Header{"Cache-Control": {"max-age=7200", "max-age=3600"}}, time.Hour, false},
		{"age", http.Header{"Cache-Control": {"max-age=3600"}, "Age": {"600"}}, 50 * time.Minute, false},
		{"age past max-age", http.Header{"Cache-Control": {"max-age=3600"}, "Age": {"9999"}}, minTTL, false},
		{"floor", http.Header{"Cache-Control": {"max-age=1"}}, minTTL, false},
		{"ceiling", http.Header{"Cache-Control": {"max-age=999999999999999999999"}}, maxTTL, false},
		{"invalid", http.Header{"Cache-Control": {"max-age=-5"}}, minTTL, false},
		{"no-store", http.Header{"Cache-Control": {"no-store, max-age=3600"}}, minTTL, true},
		{"no-cache", http.Header{"Cache-Control": {"max-age=3600, no-cache"}}, minTTL, false},
		{"expires", http.Header{"Expires": {at(time.Hour)}}, time.Hour, false},
		{"expires with date", http.Header{"Expires": {at(2 * time.Hour)}, "Date": {at(time.Hour)}}, time.Hour, false},
		{"expires in the past", http.Header{"Expires": {at(-time.Hour)}}, minTTL, false},
		{"max-age beats expires", http.Header{"Cache-Control": {"max-age=3600"}, "Expires": {at(2 * time.Hour)}}, time.Hour, false},
		{"expires 0", http.Header{"Expires": {"0"}}, minTTL, false},
	} {
		if ttl, noStore := lifetime(tt.h, now); ttl != tt.ttl || noStore != tt.noStore {
			t.Errorf("%s: got %v, %v, want %v, %v", tt.name, ttl, noStore, tt.ttl, tt.noStore)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Duration{
		"": 0, "120": 2 * time.Minute, "-1": 0, "junk": 0,
		now.Add(time.Minute).Format(http.TimeFormat):  time.Minute,
		now.Add(-time.Minute).Format(http.TimeFormat): 0,
	} {
		if got := retryAfter(in, now); got != want {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}

type directoryVector struct {
	Authority, Body string
	Headers         map[string]string
}

func loadDirectoryVector(t testing.TB) (directoryVector, http.Header) {
	t.Helper()
	data, err := os.ReadFile("../../testdata/draft-01.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Directory directoryVector }
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for k, v := range file.Directory.Headers {
		h.Set(k, v)
	}
	return file.Directory, h
}

// TestProve uses draft -01 appendix E.2.3.
func TestProve(t *testing.T) {
	vec, h := loadDirectoryVector(t)
	keys, err := jwk.ParseSet([]byte(vec.Body))
	if err != nil {
		t.Fatal(err)
	}
	valid := time.Unix(1735689600, 0)
	type input struct {
		h         http.Header
		authority string
		body      string
		now       time.Time
	}
	set := func(name, value string) func(*input) {
		return func(in *input) { in.h.Set(name, value) }
	}
	replace := func(old, new string) func(*input) {
		return func(in *input) {
			v := in.h.Get("Signature-Input")
			if !strings.Contains(v, old) {
				t.Fatalf("%q is not in %q", old, v)
			}
			in.h.Set("Signature-Input", strings.Replace(v, old, new, 1))
		}
	}
	for _, tt := range []struct {
		name           string
		change         func(*input)
		proven, signed bool
	}{
		{"valid", func(*input) {}, true, true},
		{"other authority", func(in *input) { in.authority = "evil.test" }, false, true},
		{"changed body", func(in *input) { in.body += " " }, false, true},
		{"created in the future", func(in *input) { in.now = valid.Add(-time.Second) }, false, true},
		{"expired", func(in *input) { in.now = time.Unix(4889289601, 0) }, false, true},
		{"no digest", func(in *input) { in.h.Del("Content-Digest") }, false, true},
		{"unknown digest", set("Content-Digest", "md5=:aGk=:"), false, true},
		{"bad digest header", set("Content-Digest", "sha-256=("), false, true},
		{"digest not covered", replace(` "content-digest"`, ""), false, true},
		{"authority without req", replace(`;req`, ""), false, true},
		{"no expires", replace(";expires=4889289600", ""), false, true},
		{"unknown component", replace(`"content-digest"`, `"content-digest" "@new"`), false, true},
		{"unknown key", replace("poqk", "xxxx"), false, true},
		{"other tag", replace(directoryTag, "web-bot-auth"), false, false},
		{"no signature for label", set("Signature", "other=:aGk=:"), false, true},
		{"unparseable signature", set("Signature", "("), false, false},
		{"unparseable input", set("Signature-Input", "("), false, false},
	} {
		in := input{h.Clone(), vec.Authority, vec.Body, valid}
		tt.change(&in)
		proven, signed := prove(in.h, in.authority, []byte(in.body), keys, in.now)
		if proven[keys[0].Thumbprint] != tt.proven || signed != tt.signed {
			t.Errorf("%s: got %v, %v", tt.name, proven, signed)
		}
	}
}

func FuzzLifetime(f *testing.F) {
	f.Add(`max-age="1\"", no-store`, "5", "Tue, 29 Dec 2026 12:00:00 GMT", "120")
	f.Fuzz(func(t *testing.T, cc, age, expires, retry string) {
		now := time.Unix(1_800_000_000, 0)
		h := http.Header{"Cache-Control": {cc}, "Age": {age}, "Expires": {expires}}
		if ttl, _ := lifetime(h, now); ttl < minTTL || ttl > maxTTL {
			t.Fatalf("ttl %v is out of bounds", ttl)
		}
		if d := retryAfter(retry, now); d < 0 {
			t.Fatalf("negative delay %v", d)
		}
	})
}

func FuzzProve(f *testing.F) {
	vec, h := loadDirectoryVector(f)
	keys, err := jwk.ParseSet([]byte(vec.Body))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(h.Get("Signature-Input"), h.Get("Signature"), h.Get("Content-Digest"))
	f.Fuzz(func(t *testing.T, input, sig, digest string) {
		h := http.Header{"Signature-Input": {input}, "Signature": {sig}, "Content-Digest": {digest}}
		// The body is not the one that was signed, so nothing can be proven.
		if proven, _ := prove(h, vec.Authority, []byte(vec.Body+" "), keys, time.Unix(1_800_000_000, 0)); len(proven) > 0 {
			t.Fatal(fmt.Sprint("proved ", proven))
		}
	})
}
