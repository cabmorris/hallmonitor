package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// The signer shares no code with the library, so a verified demo request also
// checks the library against a second implementation.

const (
	directoryPath      = "/.well-known/http-message-signatures-directory"
	directoryMediaType = "application/http-message-signatures-directory+json"
	label              = "demo"
	requestLifetime    = time.Minute
	directoryLifetime  = 2 * time.Hour // longer than the directory's max-age
)

// agent is the demo agent: an Ed25519 key and the URL that publishes it.
type agent struct {
	key   ed25519.PrivateKey
	keyID string
	url   string // the directory
	jwks  []byte
}

// newAgent makes the agent for host. An empty seed gives a random key.
func newAgent(seed, host string) (*agent, error) {
	raw := make([]byte, ed25519.SeedSize)
	if seed == "" {
		rand.Read(raw)
	} else {
		var err error
		if raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(seed)); err != nil || len(raw) != ed25519.SeedSize {
			return nil, errors.New("DEMO_AGENT_SEED must be 32 bytes in base64")
		}
	}
	a := &agent{key: ed25519.NewKeyFromSeed(raw), url: "https://" + host + directoryPath}
	x := base64.RawURLEncoding.EncodeToString(a.key.Public().(ed25519.PublicKey))
	// RFC 7638: the thumbprint is over the required members, in this order.
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	a.keyID = base64.RawURLEncoding.EncodeToString(sum[:])
	var err error
	a.jwks, err = json.Marshal(map[string]any{"keys": []map[string]string{
		{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": a.keyID, "use": "sig"},
	}})
	return a, err
}

// component is one line of a signature base (RFC 9421 section 2.5).
type component struct{ id, value string }

// sign returns the Signature-Input and Signature values over components.
func (a *agent) sign(components []component, tag string, now time.Time, lifetime time.Duration) (input, signature string) {
	var ids []string
	var base strings.Builder
	for _, c := range components {
		ids = append(ids, c.id)
		fmt.Fprintf(&base, "%s: %s\n", c.id, c.value)
	}
	params := fmt.Sprintf(`(%s);created=%d;expires=%d;keyid="%s";alg="ed25519";tag="%s"`,
		strings.Join(ids, " "), now.Unix(), now.Add(lifetime).Unix(), a.keyID, tag)
	fmt.Fprintf(&base, `"@signature-params": %s`, params)
	sig := ed25519.Sign(a.key, []byte(base.String()))
	return label + "=" + params, label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":"
}

// signRequest signs r's host, and its X-Demo-Note header if it has one.
func (a *agent) signRequest(r *http.Request, now time.Time) {
	components := []component{
		{`"@authority"`, r.URL.Host},
		{`"signature-agent";key="` + label + `"`, `"` + a.url + `"`},
	}
	if note := r.Header.Get(noteHeader); note != "" {
		components = append(components, component{`"x-demo-note"`, note})
	}
	input, sig := a.sign(components, "web-bot-auth", now, requestLifetime)
	r.Header.Set("Signature-Agent", label+`="`+a.url+`"`)
	r.Header.Set("Signature-Input", input)
	r.Header.Set("Signature", sig)
}

// serveDirectory publishes the public key. The response is signed as draft -01
// appendix B.1 describes, which proves that the host holds the private key.
func (a *agent) serveDirectory(authority string) http.HandlerFunc {
	sum := sha256.Sum256(a.jwks)
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	return func(w http.ResponseWriter, _ *http.Request) {
		input, sig := a.sign([]component{
			{`"@authority";req`, authority},
			{`"content-digest"`, digest},
		}, "http-message-signatures-directory", time.Now(), directoryLifetime)
		h := w.Header()
		h.Set("Content-Type", directoryMediaType)
		h.Set("Cache-Control", "max-age=3600")
		h.Set("Content-Digest", digest)
		h.Set("Signature-Input", input)
		h.Set("Signature", sig)
		w.Write(a.jwks)
	}
}
