package verify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
)

// TestCloudflareSamples verifies requests signed by Cloudflare's web-bot-auth
// TypeScript library. testdata/cloudflare/generate.mjs made them.
func TestCloudflareSamples(t *testing.T) {
	var file struct {
		Created int64
		Agent   string
		JWKS    json.RawMessage
		Samples []struct {
			Name, Method, URL string
			Headers           map[string]string
		}
	}
	readJSON(t, "cloudflare/samples.json", &file)
	agent, err := canon.Dictionary(file.Agent)
	if err != nil {
		t.Fatal(err)
	}
	keys := StaticKeys{}
	if err := keys.Add(agent, file.JWKS); err != nil {
		t.Fatal(err)
	}
	v := New(Config{Keys: keys, Now: func() time.Time { return time.Unix(file.Created+10, 0) }})
	if len(file.Samples) != 7 {
		t.Fatalf("got %d samples, want 7", len(file.Samples))
	}
	for _, s := range file.Samples {
		t.Run(s.Name, func(t *testing.T) {
			u, err := url.Parse(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			r := &http.Request{Method: s.Method, Host: u.Host, RequestURI: u.RequestURI(), Header: http.Header{}}
			for k, val := range s.Headers {
				r.Header.Set(k, val)
			}
			m := sigbase.FromRequest(r, u.Scheme, u.Host)
			if got := v.Verify(context.Background(), &m); !got.Verified || got.Agent.ID != file.Agent {
				t.Errorf("got %+v", got)
			}
			m.Authority = "other.example"
			if got := v.Verify(context.Background(), &m); got.Reason != BadSignature {
				t.Errorf("at another authority: got %+v", got)
			}
		})
	}
}
