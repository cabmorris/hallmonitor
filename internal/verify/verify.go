// Package verify checks the Web Bot Auth signatures on a request, following the
// flow in PLAN.md section 7.
package verify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/sfv"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
)

// Tag is the tag parameter of a Web Bot Auth signature.
const Tag = "web-bot-auth"

const (
	// MaxSignatures is the most Web Bot Auth signatures accepted on a request.
	MaxSignatures = 4
	// Skew is the clock difference allowed when checking created and expires.
	Skew = 60 * time.Second
)

// Reason says why a signature is not verified. It is empty for a verified one.
type Reason string

// The reason codes in PLAN.md section 3.
const (
	Malformed            Reason = "malformed"
	MissingComponent     Reason = "missing_component"
	TooManySignatures    Reason = "too_many_signatures"
	BadSignature         Reason = "bad_signature"
	Expired              Reason = "expired"
	NotYetValid          Reason = "not_yet_valid"
	WindowTooLong        Reason = "window_too_long"
	TestKey              Reason = "test_key"
	UnsupportedAlg       Reason = "unsupported_alg"
	AuthorityMismatch    Reason = "authority_mismatch"
	KeyUnavailable       Reason = "key_unavailable"
	MissingParameter     Reason = "missing_parameter"
	UnsupportedComponent Reason = "unsupported_component"
	AlgMismatch          Reason = "alg_mismatch"
	UnsupportedKey       Reason = "unsupported_key"
	KeyExpired           Reason = "key_expired"
	KeyNotYetValid       Reason = "key_not_yet_valid"
)

// Keys finds agents' keys. A lookup must use both the agent and the key ID:
// with the key ID alone, one agent's key would verify a request that names
// another agent (draft -01 section 5.4).
type Keys interface {
	// Lookup returns nil when the agent has no such key or its keys cannot be
	// obtained.
	Lookup(ctx context.Context, agent canon.URL, keyID string) *jwk.Key
}

// StaticKeys holds keys supplied in configuration, by agent URL key and then
// as in jwk.Index.
type StaticKeys map[string]map[string]*jwk.Key

// Add parses jwks and stores its keys for agent.
func (s StaticKeys) Add(agent canon.URL, jwks []byte) error {
	keys, err := jwk.ParseSet(jwks)
	if err != nil {
		return err
	}
	s[agent.Key] = jwk.Index(keys)
	return nil
}

// Lookup implements Keys.
func (s StaticKeys) Lookup(_ context.Context, agent canon.URL, keyID string) *jwk.Key {
	return s[agent.Key][keyID]
}

// Result is the outcome for a request.
type Result struct {
	Signed   bool // a Web Bot Auth signature is present
	Verified bool
	// Agent is the agent the request names. It is a claim unless Verified is
	// set. It is empty when no agent URL could be read.
	Agent  canon.URL
	Reason Reason
}

// Config configures a Verifier.
type Config struct {
	Keys Keys
	// Hostnames lists the accepted hosts. An entry without a port accepts any
	// port. If the list is empty, every host is accepted.
	Hostnames   []string
	MaxValidity time.Duration
	Logger      *slog.Logger
	Now         func() time.Time
}

// Verifier checks requests. It is safe for concurrent use.
type Verifier struct {
	keys          Keys
	hostnames     map[string]bool
	maxValidity   int64
	log           *slog.Logger
	now           func() time.Time
	allowTestKeys bool // set only by tests, which use the draft's vectors
}

// New returns a Verifier. MaxValidity defaults to 24 hours, Logger to one that
// discards, and Now to time.Now.
func New(c Config) *Verifier {
	v := &Verifier{keys: c.Keys, maxValidity: int64(c.MaxValidity / time.Second), log: c.Logger, now: c.Now}
	if c.MaxValidity == 0 {
		v.maxValidity = int64(24 * time.Hour / time.Second)
	}
	if v.log == nil {
		v.log = slog.New(slog.DiscardHandler)
	}
	if v.now == nil {
		v.now = time.Now
	}
	if len(c.Hostnames) > 0 {
		v.hostnames = make(map[string]bool, len(c.Hostnames))
		for _, h := range c.Hostnames {
			v.hostnames[strings.ToLower(h)] = true
		}
	}
	return v
}

// scratch holds the buffers one Verify call needs.
type scratch struct {
	agent, input, sigs sfv.Parser
	builder            sigbase.Builder
	base, sig          []byte
	alt                sigbase.Message
}

var pool = sync.Pool{New: func() any { return new(scratch) }}

func (s *scratch) release() {
	s.agent.Reset()
	s.input.Reset()
	s.sigs.Reset()
	s.builder.Reset()
	s.alt = sigbase.Message{}
	pool.Put(s)
}

// Verify checks every Web Bot Auth signature on m, which must be a request.
func (v *Verifier) Verify(ctx context.Context, m *sigbase.Message) Result {
	inputLines, sigLines := m.Header["Signature-Input"], m.Header["Signature"]
	if len(inputLines) == 0 || len(sigLines) == 0 {
		return Result{}
	}
	s := pool.Get().(*scratch)
	defer s.release()

	inputs, err := s.input.Dictionary(inputLines)
	var sigs []sfv.Member
	if err == nil {
		sigs, err = s.sigs.Dictionary(sigLines)
	}
	if err != nil {
		if !claimsWebBotAuth(m.Header) {
			return Result{}
		}
		return v.reject(ctx, "signature headers cannot be parsed", Malformed)
	}

	var ours [MaxSignatures]sfv.Member
	n := 0
	for i := range inputs {
		tag, _ := inputs[i].Params.Get("tag")
		if tag.Kind != sfv.String || tag.Text() != Tag {
			continue
		}
		if n < MaxSignatures {
			ours[n] = inputs[i]
		}
		n++
	}
	if n == 0 {
		return Result{}
	}
	agents, ok := parseAgents(&s.agent, m.Header["Signature-Agent"])
	if !ok {
		return v.reject(ctx, "Signature-Agent is absent or cannot be parsed", Malformed)
	}
	if n > MaxSignatures {
		r := v.reject(ctx, "too many signatures", TooManySignatures)
		r.Agent, _ = agents.find(ours[0].Key)
		return r
	}

	// Every signature is evaluated, because each is independent evidence and
	// each is logged. The first verified one names the agent.
	var result Result
	debug := v.log.Enabled(ctx, slog.LevelDebug)
	for i := range ours[:n] {
		r := v.check(ctx, s, m, agents, ours[i], sigs)
		if debug {
			v.logSignature(ctx, ours[i], r)
		}
		if i == 0 || (r.Verified && !result.Verified) {
			result = r
		}
	}
	return result
}

func (v *Verifier) reject(ctx context.Context, msg string, reason Reason) Result {
	v.log.LogAttrs(ctx, slog.LevelDebug, msg, slog.String("reason", string(reason)))
	return Result{Signed: true, Reason: reason}
}

// logSignature leaves out the signature value.
func (v *Verifier) logSignature(ctx context.Context, sig sfv.Member, r Result) {
	keyID, _ := sig.Params.Get("keyid")
	alg, _ := sig.Params.Get("alg")
	created, _ := sig.Params.Get("created")
	expires, _ := sig.Params.Get("expires")
	components := ""
	if sig.IsInner {
		components = string(sfv.AppendMember(nil, sfv.Member{IsInner: true, Inner: sig.Inner}))
	}
	v.log.LogAttrs(ctx, slog.LevelDebug, "signature checked",
		slog.String("label", sig.Key),
		slog.Bool("verified", r.Verified),
		slog.String("reason", string(r.Reason)),
		slog.String("agent", r.Agent.ID),
		slog.String("keyid", keyID.Text()),
		slog.String("alg", alg.Text()),
		slog.Int64("created", created.Int()),
		slog.Int64("expires", expires.Int()),
		slog.String("components", components),
	)
}

// claimsWebBotAuth reports whether unparseable signature headers look like Web
// Bot Auth. Without a parsed tag, this is the only evidence.
func claimsWebBotAuth(h http.Header) bool {
	if len(h["Signature-Agent"]) > 0 {
		return true
	}
	for _, l := range h["Signature-Input"] {
		if strings.Contains(l, Tag) {
			return true
		}
	}
	return false
}

// agentSet is a parsed Signature-Agent field.
type agentSet struct {
	legacy  bool
	value   sfv.Value // the legacy form's value
	members []sfv.Member
}

// parseAgents accepts the dictionary form and the legacy bare string. A string
// starts with a double quote and a dictionary key does not (draft -01 section
// 5.2.1).
func parseAgents(p *sfv.Parser, lines []string) (agentSet, bool) {
	if len(lines) == 0 {
		return agentSet{}, false
	}
	if strings.HasPrefix(strings.TrimLeft(lines[0], " "), `"`) {
		it, err := p.Item(lines)
		if err != nil || len(it.Params) > 0 {
			return agentSet{}, false
		}
		return agentSet{legacy: true, value: it.Value}, true
	}
	ms, err := p.Dictionary(lines)
	return agentSet{members: ms}, err == nil && len(ms) > 0
}

// find returns the agent URL for a signature label.
//
// Section 5.2.1 ties the member key to the label, while section 6.6.1 lets an
// intermediary change the label and not the key. PLAN.md section 7 follows
// 5.2.1, so a relabeled signature does not verify.
func (a agentSet) find(label string) (canon.URL, bool) {
	if a.legacy {
		u, err := canon.Parse(a.value.Text())
		return u, err == nil
	}
	for i := range a.members {
		m := &a.members[i]
		if m.Key != label {
			continue
		}
		// Section 5.2.1: a member with parameters must be ignored.
		if m.IsInner || m.Value.Kind != sfv.String || len(m.Params) > 0 {
			break
		}
		u, err := canon.Parse(m.Value.Text())
		return u, err == nil
	}
	return canon.URL{}, false
}

// check evaluates one signature, with the cheapest checks first.
func (v *Verifier) check(ctx context.Context, s *scratch, m *sigbase.Message, agents agentSet, sig sfv.Member, sigs []sfv.Member) Result {
	r := Result{Signed: true}
	var ok bool
	if r.Agent, ok = agents.find(sig.Key); !ok {
		r.Reason = Malformed
		return r
	}
	r.Reason = v.reason(ctx, s, m, agents.legacy, r.Agent, sig, sigs)
	r.Verified = r.Reason == ""
	return r
}

func (v *Verifier) reason(ctx context.Context, s *scratch, m *sigbase.Message, legacy bool, agent canon.URL, sig sfv.Member, sigs []sfv.Member) Reason {
	var value sfv.Value
	for i := range sigs {
		if sigs[i].Key == sig.Key {
			value = sigs[i].Value
		}
	}
	if !sig.IsInner || value.Kind != sfv.Bytes {
		return Malformed
	}

	created, okC := sig.Params.Get("created")
	expires, okE := sig.Params.Get("expires")
	keyParam, okK := sig.Params.Get("keyid")
	if !okC || !okE || !okK {
		return MissingParameter
	}
	if created.Kind != sfv.Integer || expires.Kind != sfv.Integer || keyParam.Kind != sfv.String || expires.Int() < created.Int() {
		return Malformed
	}
	now := v.now().Unix()
	const skew = int64(Skew / time.Second)
	switch {
	case created.Int() > now+skew:
		return NotYetValid
	case expires.Int() < now-skew:
		return Expired
	case expires.Int()-created.Int() > v.maxValidity:
		return WindowTooLong
	}

	if !coversRequired(sig, legacy) {
		return MissingComponent
	}
	if !v.acceptsHost(m.Authority) {
		return AuthorityMismatch
	}

	want := jwk.Unsupported // no alg parameter: the key decides
	if alg, ok := sig.Params.Get("alg"); ok {
		if alg.Kind != sfv.String {
			return Malformed
		}
		if want = keyType(alg.Text()); want == jwk.Unsupported {
			return UnsupportedAlg
		}
	}
	keyID := keyParam.Text()
	if !v.allowTestKeys && isTestKey(keyID) {
		return TestKey
	}
	key := v.keys.Lookup(ctx, agent, keyID)
	switch {
	case key == nil:
		return KeyUnavailable
	case !v.allowTestKeys && isTestKey(key.Thumbprint): // keyid can be a kid
		return TestKey
	case key.Type == jwk.Unsupported:
		return UnsupportedKey
	case want != jwk.Unsupported && want != key.Type:
		return AlgMismatch
	case now < key.NotBefore:
		return KeyNotYetValid
	case now >= key.NotAfter:
		return KeyExpired
	}

	// A plain http request may have reached a proxy over https. The signature
	// says which: only the scheme the agent signed can verify.
	if m.Scheme == "http" && dependsOnScheme(sig, m.Authority) {
		s.alt = *m
		s.alt.Scheme = "https"
		s.alt.Authority = sigbase.NormalizeAuthority(m.Authority, "https")
		if s.verify(&s.alt, sig, value, key) == "" {
			return ""
		}
	}
	return s.verify(m, sig, value, key)
}

// verify builds the signature base and checks the signature value.
func (s *scratch) verify(m *sigbase.Message, sig sfv.Member, value sfv.Value, key *jwk.Key) Reason {
	var err error
	if s.base, err = s.builder.Append(s.base[:0], m, sig); err != nil {
		switch {
		case errors.Is(err, sigbase.ErrMissing):
			return MissingComponent
		case errors.Is(err, sigbase.ErrUnsupported):
			return UnsupportedComponent
		}
		return Malformed
	}
	s.sig = value.AppendBytes(s.sig[:0])
	if !Signature(key, s.base, s.sig) {
		return BadSignature
	}
	return ""
}

// coversRequired reports whether sig covers the components in draft -01 section
// 5.2: @authority or @target-uri, and the label's own Signature-Agent member.
func coversRequired(sig sfv.Member, legacy bool) bool {
	var target, agent bool
	for i := range sig.Inner {
		c := &sig.Inner[i]
		if c.Value.Kind != sfv.String {
			continue
		}
		switch c.Value.Text() {
		case "@authority", "@target-uri":
			target = true
		case "signature-agent":
			key, ok := c.Params.Get("key")
			if legacy {
				agent = agent || len(c.Params) == 0
			} else {
				agent = agent || (ok && key.Kind == sfv.String && key.Text() == sig.Key)
			}
		}
	}
	return target && agent
}

// dependsOnScheme reports whether the signature base for sig would differ
// between http and https. The authority does when it names the https port.
func dependsOnScheme(sig sfv.Member, authority string) bool {
	if strings.HasSuffix(authority, ":443") {
		return true
	}
	for i := range sig.Inner {
		switch sig.Inner[i].Value.Text() {
		case "@target-uri", "@scheme":
			return true
		}
	}
	return false
}

func (v *Verifier) acceptsHost(authority string) bool {
	if v.hostnames == nil || v.hostnames[authority] {
		return true
	}
	// The colons in an IPv6 literal come before "]".
	if i := strings.LastIndexByte(authority, ':'); i > strings.LastIndexByte(authority, ']') {
		return v.hostnames[authority[:i]]
	}
	return false
}

// keyType maps an RFC 9421 algorithm name to the key type it needs. HMAC is
// refused with every other unlisted name: draft -01 section 6.4 rules out
// shared secrets.
func keyType(alg string) jwk.Type {
	switch alg {
	case "ed25519":
		return jwk.Ed25519
	case "rsa-pss-sha512":
		return jwk.RSA
	case "ecdsa-p256-sha256":
		return jwk.P256
	}
	return jwk.Unsupported
}

// isTestKey reports whether a thumbprint names a public test key: the asymmetric keys
// in RFC 9421 appendix B.1, whose private halves are published. Draft -01
// section 6.8 says to reject them.
func isTestKey(thumbprint string) bool {
	switch thumbprint {
	case "BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo", // test-key-rsa
		"oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA", // test-key-rsa-pss
		"ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI", // test-key-ecc-p256
		"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U": // test-key-ed25519
		return true
	}
	return false
}

// Signature reports whether sig is key's signature over base.
func Signature(key *jwk.Key, base, sig []byte) bool {
	switch pub := key.Public.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(pub, base, sig)
	case *rsa.PublicKey:
		sum := sha512.Sum512(base)
		return rsa.VerifyPSS(pub, crypto.SHA512, sum[:], sig, &rsa.PSSOptions{SaltLength: sha512.Size}) == nil
	case *ecdsa.PublicKey:
		if len(sig) != 64 { // r and s, 32 bytes each (RFC 9421 section 3.3.4)
			return false
		}
		sum := sha256.Sum256(base)
		return ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}
