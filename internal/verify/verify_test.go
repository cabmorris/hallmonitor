package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/sfv"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
)

const (
	agentURL = "https://agent.test/keys"
	testNow  = 1_800_000_000
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// signer is a private key with its JWK.
type signer struct {
	jwk   string
	keyID string
	sign  func(base []byte) []byte
}

func newSigner(t testing.TB, jwkText string, sign func([]byte) []byte) signer {
	t.Helper()
	ks, err := jwk.ParseSet([]byte(`{"keys":[` + jwkText + `]}`))
	if err != nil || len(ks) != 1 {
		t.Fatalf("bad test key %s: %v", jwkText, err)
	}
	return signer{jwkText, ks[0].Thumbprint, sign}
}

func edSigner(t testing.TB, extra string) signer {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return newSigner(t, `{"kty":"OKP","crv":"Ed25519","x":"`+b64(pub)+`"`+extra+`}`,
		func(b []byte) []byte { return ed25519.Sign(priv, b) })
}

func ecSigner(t testing.TB) signer {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return newSigner(t, `{"kty":"EC","crv":"P-256","x":"`+b64(p[1:33])+`","y":"`+b64(p[33:])+`"}`, func(b []byte) []byte {
		sum := sha256.Sum256(b)
		r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	})
}

func rsaSigner(t testing.TB, salt int) signer {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return newSigner(t, `{"kty":"RSA","e":"AQAB","n":"`+b64(priv.N.Bytes())+`"}`, func(b []byte) []byte {
		sum := sha512.Sum512(b)
		sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA512, sum[:], &rsa.PSSOptions{SaltLength: salt})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	})
}

func message() *sigbase.Message {
	return &sigbase.Message{
		Method: "GET", Scheme: "https", Authority: "site.test", Host: "site.test",
		Target: "/", Path: "/", Header: http.Header{},
	}
}

func appendHeader(h http.Header, name, value string) {
	if old := h.Get(name); old != "" {
		value = old + ", " + value
	}
	h.Set(name, value)
}

// params builds signature parameters valid at testNow.
func params(keyID string) string {
	return fmt.Sprintf(`;created=%d;expires=%d;keyid="%s";tag="web-bot-auth"`, testNow-10, testNow+300, keyID)
}

// attach signs m and adds the headers for label.
func attach(t testing.TB, m *sigbase.Message, s signer, label, agent, member string) {
	t.Helper()
	if agent != "" {
		appendHeader(m.Header, "Signature-Agent", label+`="`+agent+`"`)
	}
	appendHeader(m.Header, "Signature-Input", label+"="+member)
	var p sfv.Parser
	ms, err := p.Dictionary([]string{label + "=" + member})
	if err != nil {
		t.Fatalf("%s: %v", member, err)
	}
	var b sigbase.Builder
	base, err := b.Append(nil, m, ms[0])
	sig := []byte("the base could not be built")
	if err == nil {
		sig = s.sign(base)
	}
	appendHeader(m.Header, "Signature", label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
}

func covered(label string) string { return `("@authority" "signature-agent";key="` + label + `")` }

func verifier(t testing.TB, c Config, agents map[string][]signer) *Verifier {
	t.Helper()
	static := StaticKeys{}
	for agent, signers := range agents {
		u, err := canon.Parse(agent)
		if err != nil {
			t.Fatal(err)
		}
		var list []string
		for _, s := range signers {
			list = append(list, s.jwk)
		}
		if err := static.Add(u, []byte(`{"keys":[`+strings.Join(list, ",")+`]}`)); err != nil {
			t.Fatal(err)
		}
	}
	c.Keys = static
	if c.Now == nil {
		c.Now = func() time.Time { return time.Unix(testNow, 0) }
	}
	return New(c)
}

func readJSON(t testing.TB, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("../../testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

type vector struct {
	Name, Base string
	Headers    map[string]string
}

func TestDraftVectors(t *testing.T) {
	var file struct{ Requests []vector }
	readJSON(t, "draft-01.json", &file)
	keys, err := os.ReadFile("../../testdata/rfc9421-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	static := StaticKeys{}
	u, err := canon.Parse("https://signature-agent.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := static.Add(u, keys); err != nil {
		t.Fatal(err)
	}
	if len(file.Requests) != 4 {
		t.Fatalf("got %d vectors, want 4", len(file.Requests))
	}
	for _, vec := range file.Requests {
		t.Run(vec.Name, func(t *testing.T) {
			m := &sigbase.Message{Authority: "example.com", Header: http.Header{}}
			for k, val := range vec.Headers {
				m.Header.Set(k, val)
			}
			// Two of the vectors are valid for a century.
			v := New(Config{Keys: static, MaxValidity: 200 * 365 * 24 * time.Hour,
				Now: func() time.Time { return time.Unix(1735689700, 0) }})
			if r := v.Verify(context.Background(), m); r.Reason != TestKey {
				t.Errorf("test keys must be rejected by default: got %+v", r)
			}
			v.allowTestKeys = true
			want := "https://signature-agent.test" + canon.WellKnownPath
			if r := v.Verify(context.Background(), m); !r.Verified || r.Agent.ID != want {
				t.Errorf("got %+v", r)
			}
			m.Authority = "example.org"
			if r := v.Verify(context.Background(), m); r.Reason != BadSignature {
				t.Errorf("other authority: got %+v", r)
			}
		})
	}
}

// These check the signature step alone. RFC 9421's vectors are not Web Bot Auth
// signatures, and the directory response is not a request.
func TestSignatureVectors(t *testing.T) {
	data, err := os.ReadFile("../../testdata/rfc9421-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwk.ParseSet(data)
	if err != nil {
		t.Fatal(err)
	}
	var rfc struct{ Vectors []vector }
	readJSON(t, "rfc9421.json", &rfc)
	var draft struct{ Directory vector }
	readJSON(t, "draft-01.json", &draft)
	index := map[string]int{"B.2.1": 1, "B.2.2": 1, "B.2.3": 1, "B.2.4": 2, "B.2.6": 3, "E.2.3": 3}
	vectors := append(rfc.Vectors, draft.Directory)
	if len(vectors) != len(index) {
		t.Fatalf("got %d vectors, want %d", len(vectors), len(index))
	}
	for _, vec := range vectors {
		var p sfv.Parser
		ms, err := p.Dictionary([]string{vec.Headers["Signature"]})
		if err != nil {
			t.Fatal(err)
		}
		key, sig := &keys[index[vec.Name]], ms[0].Value.AppendBytes(nil)
		if !Signature(key, []byte(vec.Base), sig) {
			t.Errorf("%s: does not verify", vec.Name)
		}
		if Signature(key, []byte(vec.Base+" "), sig) || Signature(key, []byte(vec.Base), sig[1:]) || Signature(key, []byte(vec.Base), nil) {
			t.Errorf("%s: verifies after a change", vec.Name)
		}
	}
	if Signature(&jwk.Key{}, nil, nil) {
		t.Error("an unsupported key verified a signature")
	}
}

func TestAlgorithms(t *testing.T) {
	for alg, s := range map[string]signer{
		"ed25519":           edSigner(t, ""),
		"rsa-pss-sha512":    rsaSigner(t, 64),
		"ecdsa-p256-sha256": ecSigner(t),
	} {
		v := verifier(t, Config{}, map[string][]signer{agentURL: {s}})
		for _, extra := range []string{"", `;alg="` + alg + `"`} {
			m := message()
			attach(t, m, s, "sig1", agentURL, covered("sig1")+params(s.keyID)+extra)
			if r := v.Verify(context.Background(), m); !r.Verified || r.Reason != "" || r.Agent.ID != agentURL {
				t.Errorf("%s%s: got %+v", alg, extra, r)
			}
		}
	}
	// RFC 9421 section 3.3.1 fixes the salt length at 64.
	s := rsaSigner(t, 32)
	m := message()
	attach(t, m, s, "sig1", agentURL, covered("sig1")+params(s.keyID))
	if r := verifier(t, Config{}, map[string][]signer{agentURL: {s}}).Verify(context.Background(), m); r.Reason != BadSignature {
		t.Errorf("wrong salt length: got %+v", r)
	}
}

func TestUnsigned(t *testing.T) {
	v := verifier(t, Config{}, nil)
	for name, h := range map[string]http.Header{
		"no headers":            {},
		"only an agent":         {"Signature-Agent": {`a="https://a.test"`}},
		"no Signature":          {"Signature-Input": {`a=();tag="web-bot-auth"`}},
		"no Signature-Input":    {"Signature": {"a=:aGk=:"}},
		"other tag":             {"Signature-Input": {`a=();tag="other"`}, "Signature": {"a=:aGk=:"}, "Signature-Agent": {"bad("}},
		"no tag":                {"Signature-Input": {`a=()`}, "Signature": {"a=:aGk=:"}},
		"token tag":             {"Signature-Input": {`a=();tag=web-bot-auth`}, "Signature": {"a=:aGk=:"}},
		"unparseable, no claim": {"Signature-Input": {`a=(`}, "Signature": {"a=:aGk=:"}},
	} {
		m := message()
		m.Header = h
		if r := v.Verify(context.Background(), m); r != (Result{}) {
			t.Errorf("%s: got %+v", name, r)
		}
	}
}

// Every reason code must be produced by at least one case.
func TestReasons(t *testing.T) {
	good := edSigner(t, "")
	stranger := edSigner(t, "")
	ec := ecSigner(t)
	expired := edSigner(t, fmt.Sprintf(`,"exp":%d`, testNow))
	future := edSigner(t, fmt.Sprintf(`,"nbf":%d`, testNow+1))
	encryption := edSigner(t, `,"use":"enc"`)
	rfcKey := signer{keyID: "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U", sign: good.sign}
	v := verifier(t, Config{Hostnames: []string{"site.test"}}, map[string][]signer{
		agentURL:                    {good, ec, expired, future, encryption},
		"https://stranger.test/key": {stranger},
	})
	window := func(created, expires int) string {
		return fmt.Sprintf(`;created=%d;expires=%d;keyid="%s";tag="web-bot-auth"`, testNow+created, testNow+expires, good.keyID)
	}
	sign := func(s signer, member string) func(*sigbase.Message) {
		return func(m *sigbase.Message) { attach(t, m, s, "s", agentURL, member) }
	}
	valid := covered("s") + params(good.keyID)
	const day = 24 * 60 * 60

	seen := map[Reason]bool{}
	for _, tt := range []struct {
		name  string
		want  Reason // "" means verified
		setup func(m *sigbase.Message)
	}{
		{"valid", "", sign(good, valid)},
		{"target-uri instead of authority", "", sign(good, `("@target-uri" "signature-agent";key="s")`+params(good.keyID))},
		{"authority with a port", "", func(m *sigbase.Message) { m.Authority = "site.test:8443"; sign(good, valid)(m) }},
		{"created within skew", "", sign(good, covered("s")+window(60, 120))},
		{"expired within skew", "", sign(good, covered("s")+window(-120, -60))},
		{"longest window", "", sign(good, covered("s")+window(0, day))},

		{"no agent header", Malformed, func(m *sigbase.Message) { sign(good, valid)(m); m.Header.Del("Signature-Agent") }},
		{"unparseable agent header", Malformed, func(m *sigbase.Message) { sign(good, valid)(m); m.Header.Set("Signature-Agent", "s=(") }},
		{"empty agent header", Malformed, func(m *sigbase.Message) { sign(good, valid)(m); m.Header.Set("Signature-Agent", "") }},
		{"http agent", Malformed, func(m *sigbase.Message) { attach(t, m, good, "s", "http://agent.test/keys", valid) }},
		{"agent member with parameters", Malformed, func(m *sigbase.Message) {
			m.Header.Set("Signature-Agent", `s="`+agentURL+`";x`)
			attach(t, m, good, "s", "", valid)
		}},
		{"agent under another label", Malformed, func(m *sigbase.Message) {
			m.Header.Set("Signature-Agent", `other="`+agentURL+`"`)
			attach(t, m, good, "s", "", `("@authority" "signature-agent";key="other")`+params(good.keyID))
		}},
		{"unparseable input with tag", Malformed, func(m *sigbase.Message) {
			m.Header.Set("Signature-Input", `s=(;tag="web-bot-auth"`)
			m.Header.Set("Signature", "s=:aGk=:")
		}},
		{"unparseable signature with agent", Malformed, func(m *sigbase.Message) {
			sign(good, valid)(m)
			m.Header.Set("Signature", "s=:")
		}},
		{"oversized header", Malformed, func(m *sigbase.Message) {
			sign(good, valid)(m)
			m.Header.Set("Signature", m.Header.Get("Signature")+`, x="`+strings.Repeat("x", sfv.MaxInput)+`"`)
		}},
		{"no signature for label", Malformed, func(m *sigbase.Message) { sign(good, valid)(m); m.Header.Set("Signature", "z=:aGk=:") }},
		{"signature is not bytes", Malformed, func(m *sigbase.Message) { sign(good, valid)(m); m.Header.Set("Signature", `s="aGk="`) }},
		{"input is not a list", Malformed, sign(good, `"x"`+params(good.keyID))},
		{"created is not an integer", Malformed, sign(good, covered("s")+`;created="1";expires=2;keyid="k";tag="web-bot-auth"`)},
		{"expires before created", Malformed, sign(good, covered("s")+window(10, 5))},
		{"alg is not a string", Malformed, sign(good, valid+`;alg=ed25519`)},
		{"repeated component", Malformed, sign(good, `("@authority" "@authority" "signature-agent";key="s")`+params(good.keyID))},

		{"no created", MissingParameter, sign(good, covered("s")+`;expires=1800000300;keyid="k";tag="web-bot-auth"`)},
		{"no expires", MissingParameter, sign(good, covered("s")+`;created=1800000000;keyid="k";tag="web-bot-auth"`)},
		{"no keyid", MissingParameter, sign(good, covered("s")+`;created=1800000000;expires=1800000300;tag="web-bot-auth"`)},

		{"no authority", MissingComponent, sign(good, `("@method" "signature-agent";key="s")`+params(good.keyID))},
		{"no agent component", MissingComponent, sign(good, `("@authority")`+params(good.keyID))},
		{"whole agent header", MissingComponent, sign(good, `("@authority" "signature-agent")`+params(good.keyID))},
		{"covered header absent", MissingComponent, sign(good, `("@authority" "x-gone" "signature-agent";key="s")`+params(good.keyID))},
		{"unknown component", UnsupportedComponent, sign(good, `("@authority" "@new" "signature-agent";key="s")`+params(good.keyID))},

		{"created in the future", NotYetValid, sign(good, covered("s")+window(61, 120))},
		{"expired", Expired, sign(good, covered("s")+window(-120, -61))},
		{"window too long", WindowTooLong, sign(good, covered("s")+window(0, day+1))},

		{"other host", AuthorityMismatch, func(m *sigbase.Message) { m.Authority = "other.test"; sign(good, valid)(m) }},

		{"hmac", UnsupportedAlg, sign(good, valid+`;alg="hmac-sha256"`)},
		{"rsa v1.5", UnsupportedAlg, sign(good, valid+`;alg="rsa-v1_5-sha256"`)},
		{"alg for another key type", AlgMismatch, sign(good, valid+`;alg="ecdsa-p256-sha256"`)},

		{"RFC 9421 test key", TestKey, sign(rfcKey, covered("s")+params(rfcKey.keyID))},
		{"another agent's key", KeyUnavailable, sign(stranger, covered("s")+params(stranger.keyID))},
		{"encryption key", UnsupportedKey, sign(encryption, covered("s")+params(encryption.keyID))},
		{"key past exp", KeyExpired, sign(expired, covered("s")+params(expired.keyID))},
		{"key before nbf", KeyNotYetValid, sign(future, covered("s")+params(future.keyID))},

		{"signed by another key", BadSignature, sign(stranger, valid)},
		{"changed header", BadSignature, func(m *sigbase.Message) {
			m.Header.Set("X-Note", "before")
			sign(good, `("@authority" "x-note" "signature-agent";key="s")`+params(good.keyID))(m)
			m.Header.Set("X-Note", "after")
		}},
		{"changed parameter", BadSignature, func(m *sigbase.Message) {
			sign(good, valid)(m)
			m.Header.Set("Signature-Input", m.Header.Get("Signature-Input")+`;nonce="x"`)
		}},
		{"changed agent", BadSignature, func(m *sigbase.Message) {
			sign(good, valid)(m)
			m.Header.Set("Signature-Agent", `s="https://AGENT.test/keys"`)
		}},

		{"five signatures", TooManySignatures, func(m *sigbase.Message) {
			for i := range MaxSignatures + 1 {
				l := fmt.Sprintf("s%d", i)
				attach(t, m, good, l, agentURL, covered(l)+params(good.keyID))
			}
		}},
	} {
		m := message()
		tt.setup(m)
		r := v.Verify(context.Background(), m)
		seen[r.Reason] = true
		if !r.Signed || r.Reason != tt.want || r.Verified != (tt.want == "") {
			t.Errorf("%s: got %+v, want reason %q", tt.name, r, tt.want)
		}
		if r.Reason != Malformed && r.Agent.ID != agentURL {
			t.Errorf("%s: got agent %q, want the claimed URL", tt.name, r.Agent.ID)
		}
	}
	for _, reason := range []Reason{
		Malformed, MissingComponent, TooManySignatures, BadSignature, Expired, NotYetValid, WindowTooLong, TestKey,
		UnsupportedAlg, AuthorityMismatch, KeyUnavailable, MissingParameter, UnsupportedComponent, AlgMismatch,
		UnsupportedKey, KeyExpired, KeyNotYetValid,
	} {
		if !seen[reason] {
			t.Errorf("no case produces %q", reason)
		}
	}
}

func TestLegacy(t *testing.T) {
	s := edSigner(t, "")
	v := verifier(t, Config{}, map[string][]signer{
		"https://agent.test" + canon.WellKnownPath: {s},
		agentURL: {s},
	})
	for value, want := range map[string]string{
		"https://agent.test": "https://agent.test" + canon.WellKnownPath,
		agentURL:             agentURL,
	} {
		m := message()
		m.Header.Set("Signature-Agent", `"`+value+`"`)
		attach(t, m, s, "any", "", `("@authority" "signature-agent")`+params(s.keyID))
		if r := v.Verify(context.Background(), m); !r.Verified || r.Agent.ID != want {
			t.Errorf("%s: got %+v", value, r)
		}
	}
	m := message()
	m.Header.Set("Signature-Agent", `"`+agentURL+`"`)
	attach(t, m, s, "any", "", `("@authority")`+params(s.keyID))
	if r := v.Verify(context.Background(), m); r.Reason != MissingComponent {
		t.Errorf("agent not covered: got %+v", r)
	}
}

func TestMultipleSignatures(t *testing.T) {
	a, b, unknown := edSigner(t, ""), edSigner(t, ""), edSigner(t, "")
	const urlA, urlB, urlC = "https://a.test/k", "https://b.test/k", "https://c.test/k"
	v := verifier(t, Config{}, map[string][]signer{urlA: {a}, urlB: {b}})
	add := func(m *sigbase.Message, s signer, label, agent string) {
		attach(t, m, s, label, agent, covered(label)+params(s.keyID))
	}

	m := message()
	add(m, unknown, "x", urlC)
	add(m, b, "y", urlB)
	add(m, a, "z", urlA)
	if r := v.Verify(context.Background(), m); !r.Verified || r.Agent.ID != urlB {
		t.Errorf("want the first verified agent, got %+v", r)
	}

	m = message()
	add(m, unknown, "x", urlC)
	add(m, a, "y", urlB)
	if r := v.Verify(context.Background(), m); r.Verified || r.Agent.ID != urlC || r.Reason != KeyUnavailable {
		t.Errorf("want the first signature's outcome, got %+v", r)
	}

	// Signatures of other protocols are ignored and do not count to the limit.
	m = message()
	for i := range 6 {
		appendHeader(m.Header, "Signature-Input", fmt.Sprintf(`o%d=("@method");tag="other"`, i))
		appendHeader(m.Header, "Signature", fmt.Sprintf(`o%d=:aGk=:`, i))
	}
	add(m, a, "z", urlA)
	if r := v.Verify(context.Background(), m); !r.Verified || r.Agent.ID != urlA {
		t.Errorf("with other protocols: got %+v", r)
	}

	// Draft -01 section 5.2.2: an outer signature covers an inner one.
	m = message()
	add(m, a, "in", urlA)
	attach(t, m, b, "out", urlB, `("@authority" "signature-agent";key="out" "signature-agent";key="in" "signature-input";key="in" "signature";key="in")`+params(b.keyID))
	m.Header.Set("Signature-Input", strings.Join(reverse(strings.SplitN(m.Header.Get("Signature-Input"), ", ", 2)), ", "))
	if r := v.Verify(context.Background(), m); !r.Verified || r.Agent.ID != urlB {
		t.Errorf("nested: got %+v", r)
	}
}

func reverse(s []string) []string { return []string{s[1], s[0]} }

func TestHostnames(t *testing.T) {
	for _, tt := range []struct {
		host, authority string
		want            bool
	}{
		{"Site.test", "site.test", true},
		{"site.test", "site.test:8443", true},
		{"site.test:8443", "site.test:8443", true},
		{"site.test:8443", "site.test", false},
		{"site.test", "sub.site.test", false},
		{"site.test", "site.test.evil.test", false},
		{"[::1]", "[::1]:8443", true},
		{"[::1]", "[::1]", true},
		{"[:", "[::1]", false},
		{"site.test", "", false},
	} {
		if got := New(Config{Hostnames: []string{tt.host}}).acceptsHost(tt.authority); got != tt.want {
			t.Errorf("%s accepts %s: got %v", tt.host, tt.authority, got)
		}
	}
}

func TestSchemeBehindProxy(t *testing.T) {
	s := edSigner(t, "")
	v := verifier(t, Config{}, map[string][]signer{agentURL: {s}})
	for _, tt := range []struct {
		component, signed, received string // schemes
		authority                   string // as received
		ok                          bool
	}{
		{"@target-uri", "https", "http", "site.test", true},
		{"@scheme", "https", "http", "site.test", true},
		{"@target-uri", "http", "http", "site.test", true},
		{"@target-uri", "https", "https", "site.test", true},
		{"@target-uri", "http", "https", "site.test", false},
		{"@authority", "https", "http", "site.test:443", true},
		{"@authority", "https", "http", "site.test:444", false},
	} {
		m := message()
		m.Scheme = tt.signed
		member := covered("s")
		if tt.component != "@authority" {
			member = `("@authority" "` + tt.component + `" "signature-agent";key="s")`
		}
		attach(t, m, s, "s", agentURL, member+params(s.keyID))
		m.Scheme, m.Authority = tt.received, tt.authority
		if r := v.Verify(context.Background(), m); r.Verified != tt.ok || (!tt.ok && r.Reason != BadSignature) {
			t.Errorf("%+v: got %+v", tt, r)
		}
	}
}

func TestLogging(t *testing.T) {
	s := edSigner(t, "")
	m := message()
	attach(t, m, s, "sig1", agentURL, covered("sig1")+params(s.keyID))
	var p sfv.Parser
	ms, err := p.Dictionary(m.Header["Signature"])
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.Trim(string(sfv.AppendValue(nil, ms[0].Value)), ":=")
	for level, logged := range map[slog.Level]bool{slog.LevelDebug: true, slog.LevelInfo: false} {
		var buf bytes.Buffer
		log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level}))
		verifier(t, Config{Logger: log}, map[string][]signer{agentURL: {s}}).Verify(context.Background(), m)
		if out := buf.String(); strings.Contains(out, s.keyID) != logged {
			t.Errorf("level %v: got %q", level, out)
		} else if strings.Contains(out, secret) {
			t.Error("the log contains a signature value")
		}
	}
}

func TestConcurrent(t *testing.T) {
	s := edSigner(t, "")
	v := verifier(t, Config{}, map[string][]signer{agentURL: {s}})
	m := message()
	attach(t, m, s, "sig1", agentURL, covered("sig1")+params(s.keyID))
	t.Run("group", func(t *testing.T) {
		for range 8 {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				for range 100 {
					if r := v.Verify(context.Background(), m); !r.Verified || r.Agent.ID != agentURL {
						t.Fatalf("got %+v", r)
					}
				}
			})
		}
	})
}

// FuzzVerify checks that hostile headers never panic, never verify, and always
// give a consistent result. The fuzzer cannot forge a signature.
func FuzzVerify(f *testing.F) {
	s := edSigner(f, "")
	v := verifier(f, Config{}, map[string][]signer{agentURL: {s}})
	in := `s=("@authority" "signature-agent";key="s");created=1799999990;expires=1800000300;keyid="` + s.keyID + `";tag="web-bot-auth"`
	f.Add(in, "s=:aGk=:", `s="`+agentURL+`"`)
	f.Add(strings.Replace(in, `;key="s"`, "", 1), "s=:aGk=:", `"https://agent.test"`)
	f.Add(`a=(`, "b", "web-bot-auth")
	f.Fuzz(func(t *testing.T, input, sig, agent string) {
		m := message()
		m.Header["Signature-Input"] = []string{input}
		m.Header["Signature"] = []string{sig}
		if agent != "" {
			m.Header["Signature-Agent"] = []string{agent}
		}
		r := v.Verify(context.Background(), m)
		if r.Verified || r.Signed != (r.Reason != "") || (!r.Signed && r.Agent.ID != "") {
			t.Fatalf("inconsistent result %+v", r)
		}
	})
}

func BenchmarkVerify(b *testing.B) {
	for name, s := range map[string]signer{"Ed25519": edSigner(b, ""), "RSA2048": rsaSigner(b, 64), "P256": ecSigner(b)} {
		b.Run(name, func(b *testing.B) {
			v := verifier(b, Config{}, map[string][]signer{agentURL: {s}})
			m := message()
			attach(b, m, s, "sig1", agentURL, covered("sig1")+params(s.keyID))
			b.ReportAllocs()
			for b.Loop() {
				if r := v.Verify(context.Background(), m); !r.Verified {
					b.Fatalf("got %+v", r)
				}
			}
		})
	}
}

// Google signs with a short key ID, and publishes the key with that kid.
func TestShortKeyID(t *testing.T) {
	const agent = "https://agent.bot.goog"
	google, other := edSigner(t, `,"kid":"DYiMjA"`), edSigner(t, `,"kid":"mhxuPw"`)
	v := verifier(t, Config{}, map[string][]signer{agent: {google, other}, "https://b.example.com": {edSigner(t, "")}})
	try := func(v *Verifier, s signer, agent, keyID string) Result {
		m := message()
		attach(t, m, s, "g", agent, `("@target-uri" "@method" "signature-agent";key="g")`+params(keyID)+`;alg="ed25519"`)
		return v.Verify(context.Background(), m)
	}
	for _, tt := range []struct {
		name         string
		s            signer
		agent, keyID string
		want         Reason
	}{
		{"short", google, agent, "DYiMjA", ""},
		{"thumbprint", google, agent, google.keyID, ""},
		{"another key's label", google, agent, "mhxuPw", BadSignature},
		{"forged", edSigner(t, ""), agent, "DYiMjA", BadSignature},
		{"unknown label", google, agent, "dyimja", KeyUnavailable},
		{"empty", google, agent, "", KeyUnavailable},
		{"another agent", google, "https://b.example.com", "DYiMjA", KeyUnavailable},
	} {
		if r := try(v, tt.s, tt.agent, tt.keyID); r.Reason != tt.want || r.Verified != (tt.want == "") {
			t.Errorf("%s: got %+v, want %q", tt.name, r, tt.want)
		}
	}

	// A published test key stays refused under a label.
	var set struct{ Keys []map[string]any }
	readJSON(t, "rfc9421-keys.json", &set)
	for _, k := range set.Keys {
		k["kid"] = "mine"
		text, _ := json.Marshal(k)
		s := newSigner(t, string(text), func([]byte) []byte { return []byte("x") })
		v := verifier(t, Config{}, map[string][]signer{agent: {s}})
		if r := try(v, s, agent, "mine"); r.Reason != TestKey {
			t.Errorf("%v: got %+v, want %q", k["kty"], r, TestKey)
		}
	}
}
