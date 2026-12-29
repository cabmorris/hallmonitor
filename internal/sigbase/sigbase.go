// Package sigbase builds HTTP message signature bases (RFC 9421 section 2.5).
package sigbase

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cabmorris/hallmonitor/internal/sfv"
)

// MaxWork limits the bytes read and written to build one signature base. A
// component can require parsing a whole header or query, so without a limit a
// signature with many components could multiply the cost of a large request.
const MaxWork = 64 << 10

var (
	// ErrMalformed reports a component list or component value that breaks
	// RFC 9421, such as a repeated component.
	ErrMalformed = errors.New("sigbase: malformed component")
	// ErrUnsupported reports a component or parameter this package does not
	// implement, or one that does not apply to the message.
	ErrUnsupported = errors.New("sigbase: unsupported component")
	// ErrMissing reports a covered field, dictionary member or query parameter
	// that the message does not have.
	ErrMissing = errors.New("sigbase: component not in message")
	// ErrLimit reports a signature base that would exceed MaxWork.
	ErrLimit = errors.New("sigbase: signature base too large")
)

// Message is the HTTP message a signature covers.
type Message struct {
	Header http.Header

	// These fields describe a request.
	Method    string
	Scheme    string // lowercase
	Authority string // normalized with NormalizeAuthority
	Host      string // the Host header as received
	Target    string // the request target as received
	Path      string // the path before percent-decoding
	Query     string // the query without "?"
	HasQuery  bool   // the target has a "?", even if Query is empty

	// These fields describe a response. Request is the request it answers.
	Status  int
	Request *Message
}

// FromRequest describes r. The scheme and authority are arguments because they
// can come from configuration or a proxy.
func FromRequest(r *http.Request, scheme, authority string) Message {
	m := Message{
		Header:    r.Header,
		Method:    r.Method,
		Scheme:    scheme,
		Authority: authority,
		Host:      r.Host,
		Target:    r.RequestURI,
	}
	if m.Method == "" {
		m.Method = http.MethodGet
	}
	// RequestURI is what the client sent. Handlers such as http.StripPrefix
	// change URL and leave RequestURI alone.
	if m.Target == "" && r.URL != nil {
		m.Target = r.URL.RequestURI()
	}
	t := m.Target
	if !strings.HasPrefix(t, "/") { // absolute, authority or asterisk form
		_, rest, ok := strings.Cut(t, "://")
		if i := strings.IndexAny(rest, "/?"); ok && i >= 0 {
			t = rest[i:]
		} else {
			t = ""
		}
	}
	m.Path, m.Query, m.HasQuery = strings.Cut(t, "?")
	if m.Path == "" {
		m.Path = "/"
	}
	return m
}

// NormalizeAuthority lowercases host and removes the default port of scheme
// (RFC 9421 section 2.2.3).
func NormalizeAuthority(host, scheme string) string {
	switch scheme {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	return strings.ToLower(host)
}

// Builder builds signature bases. It reuses its parser between calls, so it
// must not be used concurrently. The zero Builder is ready to use.
type Builder struct {
	parser sfv.Parser
	work   int
}

// Reset drops references to earlier messages.
func (b *Builder) Reset() { b.parser.Reset() }

// Append appends the signature base for sig to dst. sig is the signature's
// Signature-Input member.
func (b *Builder) Append(dst []byte, m *Message, sig sfv.Member) ([]byte, error) {
	if !sig.IsInner {
		return dst, ErrMalformed
	}
	b.work = 0
	start := len(dst)
	for i := range sig.Inner {
		c := sig.Inner[i]
		if c.Value.Kind != sfv.String {
			return dst, ErrMalformed
		}
		for j := range i {
			if sameComponent(sig.Inner[j], c) {
				return dst, ErrMalformed
			}
		}
		dst = append(sfv.AppendItem(dst, c), ':', ' ')
		valueStart := len(dst)
		var err error
		if dst, err = b.appendValue(dst, m, c); err != nil {
			return dst, err
		}
		// A line break would let a value forge another component's line, and
		// section 2.5 step 4 forbids non-ASCII output.
		for _, ch := range dst[valueStart:] {
			if (ch < 0x20 && ch != '\t') || ch > 0x7e {
				return dst, ErrMalformed
			}
		}
		dst = append(dst, '\n')
		if b.work+len(dst)-start > MaxWork {
			return dst, ErrLimit
		}
	}
	dst = append(dst, `"@signature-params": `...)
	return sfv.AppendMember(dst, sig), nil
}

// sameComponent compares identifiers. The order of parameters is not
// significant (RFC 9421 section 2).
func sameComponent(a, b sfv.Item) bool {
	if a.Value != b.Value || len(a.Params) != len(b.Params) {
		return false
	}
	for _, p := range a.Params {
		if v, ok := b.Params.Get(p.Key); !ok || v != p.Value {
			return false
		}
	}
	return true
}

// options holds the parameters of a component identifier.
type options struct {
	key, name       string
	hasKey, hasName bool
	sf, bs, req     bool
}

func parseOptions(params sfv.Params) (options, error) {
	var o options
	for _, p := range params {
		switch p.Key {
		case "key", "name":
			if p.Value.Kind != sfv.String {
				return o, ErrMalformed
			}
			if p.Key == "key" {
				o.key, o.hasKey = p.Value.Text(), true
			} else {
				o.name, o.hasName = p.Value.Text(), true
			}
			continue
		}
		if !p.Value.Bool() {
			return o, ErrUnsupported
		}
		switch p.Key {
		case "sf":
			o.sf = true
		case "bs":
			o.bs = true
		case "req":
			o.req = true
		default: // includes tr: trailers are not available
			return o, ErrUnsupported
		}
	}
	if o.bs && (o.sf || o.hasKey) {
		return o, ErrMalformed
	}
	return o, nil
}

func (b *Builder) appendValue(dst []byte, m *Message, c sfv.Item) ([]byte, error) {
	o, err := parseOptions(c.Params)
	if err != nil {
		return dst, err
	}
	response := m.Request != nil
	if o.req {
		if !response {
			return dst, ErrUnsupported
		}
		m, response = m.Request, false
	}
	name := c.Value.Text()
	if strings.HasPrefix(name, "@") {
		if o.sf || o.bs || o.hasKey || o.hasName != (name == "@query-param") {
			return dst, ErrUnsupported
		}
		return b.appendDerived(dst, m, response, name, o.name)
	}
	if o.hasName {
		return dst, ErrUnsupported
	}
	return b.appendField(dst, m, name, o)
}

func (b *Builder) appendDerived(dst []byte, m *Message, response bool, name, param string) ([]byte, error) {
	if response {
		if name != "@status" {
			return dst, ErrUnsupported
		}
		return strconv.AppendInt(dst, int64(m.Status), 10), nil
	}
	switch name {
	case "@method":
		return append(dst, m.Method...), nil
	case "@authority":
		return append(dst, m.Authority...), nil
	case "@scheme":
		return append(dst, m.Scheme...), nil
	case "@target-uri":
		dst = append(append(append(dst, m.Scheme...), "://"...), m.Authority...)
		dst = append(dst, m.Path...)
		if m.HasQuery {
			dst = append(append(dst, '?'), m.Query...)
		}
		return dst, nil
	case "@request-target":
		return append(dst, m.Target...), nil
	case "@path":
		return append(dst, m.Path...), nil
	case "@query":
		return append(append(dst, '?'), m.Query...), nil
	case "@query-param":
		return b.appendQueryParam(dst, m.Query, param)
	}
	return dst, ErrUnsupported
}

// appendQueryParam implements RFC 9421 section 2.2.8. A parameter that occurs
// more than once must not be covered.
func (b *Builder) appendQueryParam(dst []byte, query, name string) ([]byte, error) {
	if b.work += len(query); b.work > MaxWork {
		return dst, ErrLimit
	}
	start, found := len(dst), false
	for query != "" {
		var pair string
		pair, query, _ = strings.Cut(query, "&")
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		mark := len(dst)
		var ok bool
		dst, ok = appendFormEncoded(dst, k)
		match := ok && string(dst[mark:]) == name
		dst = dst[:mark]
		if !match {
			continue
		}
		if found {
			return dst[:start], ErrMalformed
		}
		found = true
		if dst, ok = appendFormEncoded(dst, v); !ok {
			return dst[:start], ErrMalformed
		}
	}
	if !found {
		return dst, ErrMissing
	}
	return dst, nil
}

// appendFormEncoded decodes s as application/x-www-form-urlencoded and encodes
// it again with that format's percent-encode set. A space becomes %20, as in
// the examples in RFC 9421 section 2.2.8. It fails if s is not UTF-8.
func appendFormEncoded(dst []byte, s string) ([]byte, bool) {
	const hex = "0123456789ABCDEF"
	plain := true
	for i := range len(s) {
		if !isFormSafe(s[i]) {
			plain = false
			break
		}
	}
	if plain {
		return append(dst, s...), true
	}
	decoded := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '+':
			c = ' '
		case c == '%' && i+2 < len(s):
			// The form format leaves an invalid escape as it is.
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				c = byte(n)
				i += 2
			}
		}
		decoded = append(decoded, c)
	}
	if !utf8.Valid(decoded) {
		return dst, false
	}
	for _, c := range decoded {
		if isFormSafe(c) {
			dst = append(dst, c)
		} else {
			dst = append(dst, '%', hex[c>>4], hex[c&15])
		}
	}
	return dst, true
}

func isFormSafe(c byte) bool {
	return (c >= '0' && c <= '9') || (c|0x20 >= 'a' && c|0x20 <= 'z') ||
		c == '*' || c == '-' || c == '.' || c == '_'
}

func (b *Builder) appendField(dst []byte, m *Message, name string, o options) ([]byte, error) {
	if !isFieldName(name) {
		return dst, ErrMalformed
	}
	lines := m.Header[canonicalKey(name)]
	if name == "host" && len(lines) == 0 && m.Host != "" {
		lines = []string{m.Host} // net/http moves Host out of the header map
	}
	if len(lines) == 0 {
		return dst, ErrMissing
	}
	switch {
	case o.hasKey:
		ms, err := b.dictionary(lines)
		if err != nil {
			return dst, err
		}
		for i := range ms {
			if ms[i].Key == o.key {
				return sfv.AppendMember(dst, ms[i]), nil
			}
		}
		return dst, ErrMissing
	case o.sf:
		if !isDictionaryField(name) {
			return dst, ErrUnsupported // section 2.1.1: the type must be known
		}
		ms, err := b.dictionary(lines)
		if err != nil {
			return dst, err
		}
		for i := range ms {
			if i > 0 {
				dst = append(dst, ',', ' ')
			}
			dst = append(dst, ms[i].Key...)
			if !ms[i].IsInner && ms[i].Value.Bool() {
				dst = sfv.AppendParams(dst, ms[i].Params)
			} else {
				dst = sfv.AppendMember(append(dst, '='), ms[i])
			}
		}
		return dst, nil
	}
	for i, l := range lines {
		if i > 0 {
			dst = append(dst, ',', ' ')
		}
		if len(l) > MaxWork {
			return dst, ErrLimit
		}
		l = textproto.TrimString(l)
		if o.bs {
			dst = append(dst, ':')
			dst = base64.StdEncoding.AppendEncode(dst, []byte(l))
			dst = append(dst, ':')
		} else {
			dst = append(dst, l...)
		}
	}
	return dst, nil
}

func (b *Builder) dictionary(lines []string) ([]sfv.Member, error) {
	for _, l := range lines {
		b.work += len(l)
	}
	if b.work > MaxWork {
		return nil, ErrLimit
	}
	ms, err := b.parser.Dictionary(lines)
	if err != nil {
		return nil, ErrMalformed
	}
	return ms, nil
}

// canonicalKey is http.CanonicalHeaderKey without an allocation for the fields
// that every Web Bot Auth signature covers.
func canonicalKey(name string) string {
	switch name {
	case "signature-agent":
		return "Signature-Agent"
	case "signature-input":
		return "Signature-Input"
	}
	return http.CanonicalHeaderKey(name)
}

func isDictionaryField(name string) bool {
	switch name {
	case "signature-agent", "signature-input", "signature", "content-digest", "repr-digest":
		return true
	}
	return false
}

// isFieldName reports whether s is a lowercase HTTP field name.
func isFieldName(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return s != ""
}
