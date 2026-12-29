// Package sfv parses and serializes HTTP structured fields (RFC 9651).
//
// It covers the field types that Web Bot Auth uses: dictionaries whose members
// are items or inner lists, and single items. Parsed values are substrings of
// the input, so parsing allocates nothing once a Parser's buffers have grown.
package sfv

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Input limits. They bound the work an attacker can cause. The member and
// parameter limits are lower than the minimums RFC 9651 asks of general-purpose
// parsers, because no Web Bot Auth field comes near them.
const (
	MaxInput   = 8 << 10 // bytes per field, across all of its lines
	MaxMembers = 128     // members per dictionary, and items per inner list
	MaxParams  = 64      // parameters per item or inner list
)

var (
	// ErrSyntax reports input that is not a valid structured field.
	ErrSyntax = errors.New("sfv: invalid syntax")
	// ErrLimit reports input that exceeds one of the package limits.
	ErrLimit = errors.New("sfv: input limit exceeded")
)

// Kind is the type of a bare item.
type Kind uint8

// The bare item types of RFC 9651 section 3.3.
const (
	Invalid Kind = iota
	Integer
	Decimal
	String
	Token
	Bytes
	Boolean
	Date
	DisplayString
)

// Value is a bare item. The zero Value is invalid.
type Value struct {
	Kind Kind
	// raw holds the content of a String, Token, Bytes or DisplayString without
	// its delimiters. Escapes are still in place.
	raw string
	// num holds an Integer or Date, a Decimal in thousandths, or a Boolean as
	// 0 or 1.
	num     int64
	escaped bool // raw contains escapes
}

// Text returns the decoded content of a String, Token or DisplayString. It
// returns "" for other kinds.
func (v Value) Text() string {
	switch v.Kind {
	case Token:
		return v.raw
	case String:
		if v.escaped {
			return unescape(v.raw)
		}
		return v.raw
	case DisplayString:
		if v.escaped {
			return percentDecode(v.raw)
		}
		return v.raw
	}
	return ""
}

// Int returns the value of an Integer or Date, and 0 for other kinds.
func (v Value) Int() int64 {
	if v.Kind == Integer || v.Kind == Date {
		return v.num
	}
	return 0
}

// Bool returns the value of a Boolean, and false for other kinds.
func (v Value) Bool() bool { return v.Kind == Boolean && v.num == 1 }

// AppendBytes appends the decoded content of a Bytes value to dst.
func (v Value) AppendBytes(dst []byte) []byte {
	if v.Kind != Bytes {
		return dst
	}
	// The parser has already checked the alphabet and length, so decoding
	// cannot fail.
	dst, _ = base64.RawStdEncoding.AppendDecode(dst, []byte(strings.TrimRight(v.raw, "=")))
	return dst
}

// Param is one parameter of an item or inner list.
type Param struct {
	Key   string
	Value Value
}

// Params is an ordered list of parameters with unique keys.
type Params []Param

// Get returns the value of the parameter named key.
func (p Params) Get(key string) (Value, bool) {
	for i := range p {
		if p[i].Key == key {
			return p[i].Value, true
		}
	}
	return Value{}, false
}

// Item is a bare item with its parameters.
type Item struct {
	Value  Value
	Params Params
}

// Member is a dictionary member. If IsInner is set, the member is an inner list
// held in Inner. Otherwise its value is in Value. Params belongs to whichever
// is present.
type Member struct {
	Key     string
	IsInner bool
	Value   Value
	Inner   []Item
	Params  Params
}

// Parser holds buffers that are reused between calls. A result is valid until
// the next call on the same Parser. The zero Parser is ready to use. A Parser
// must not be used concurrently.
type Parser struct {
	in      string
	pos     int
	members []Member
	items   []Item
	params  []Param
}

// Reset drops references to earlier input and keeps the buffers.
func (p *Parser) Reset() {
	clear(p.members[:cap(p.members)])
	clear(p.items[:cap(p.items)])
	clear(p.params[:cap(p.params)])
	p.in, p.pos = "", 0
	p.members, p.items, p.params = p.members[:0], p.items[:0], p.params[:0]
}

func (p *Parser) start(lines []string) error {
	p.members, p.items, p.params = p.members[:0], p.items[:0], p.params[:0]
	p.in, p.pos = "", 0
	size := 0
	for _, l := range lines {
		size += len(l) + 2
	}
	if size > MaxInput+2 {
		return ErrLimit
	}
	switch len(lines) {
	case 0:
	case 1:
		p.in = lines[0]
	default:
		p.in = strings.Join(lines, ", ")
	}
	p.skipSP()
	return nil
}

// Dictionary parses the lines of a dictionary field. An absent or empty field
// is an empty dictionary. When a key repeats, the last value wins and the
// member keeps its first position.
func (p *Parser) Dictionary(lines []string) ([]Member, error) {
	if err := p.start(lines); err != nil {
		return nil, err
	}
	for !p.done() {
		m, err := p.member()
		if err != nil {
			return nil, err
		}
		if i := p.findMember(m.Key); i >= 0 {
			p.members[i] = m
		} else {
			if len(p.members) == MaxMembers {
				return nil, ErrLimit
			}
			p.members = append(p.members, m)
		}
		p.skipOWS()
		if p.done() {
			return p.members, nil
		}
		if !p.take(',') {
			return nil, ErrSyntax
		}
		p.skipOWS()
		if p.done() { // trailing comma
			return nil, ErrSyntax
		}
	}
	return p.members, nil
}

// Item parses the lines of an item field.
func (p *Parser) Item(lines []string) (Item, error) {
	if err := p.start(lines); err != nil {
		return Item{}, err
	}
	it, err := p.item()
	if err != nil {
		return Item{}, err
	}
	p.skipSP()
	if !p.done() {
		return Item{}, ErrSyntax
	}
	return it, nil
}

func (p *Parser) findMember(key string) int {
	for i := range p.members {
		if p.members[i].Key == key {
			return i
		}
	}
	return -1
}

func (p *Parser) done() bool { return p.pos >= len(p.in) }

// peek returns the next byte, or 0 at the end. NUL is never valid in a
// structured field, so 0 is unambiguous.
func (p *Parser) peek() byte {
	if p.done() {
		return 0
	}
	return p.in[p.pos]
}

func (p *Parser) take(c byte) bool {
	if !p.done() && p.in[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

func (p *Parser) skipSP() {
	for p.peek() == ' ' {
		p.pos++
	}
}

func (p *Parser) skipOWS() {
	for p.peek() == ' ' || p.peek() == '\t' {
		p.pos++
	}
}

func (p *Parser) member() (Member, error) {
	key, err := p.key()
	if err != nil {
		return Member{}, err
	}
	m := Member{Key: key}
	switch {
	case !p.take('='):
		m.Value = Value{Kind: Boolean, num: 1}
	case p.peek() == '(':
		m.IsInner = true
		m.Inner, err = p.innerList()
	default:
		m.Value, err = p.bareItem()
	}
	if err != nil {
		return Member{}, err
	}
	m.Params, err = p.parameters()
	return m, err
}

func (p *Parser) innerList() ([]Item, error) {
	p.pos++ // the caller has seen '('
	start := len(p.items)
	for {
		p.skipSP()
		if p.take(')') {
			return p.items[start:len(p.items):len(p.items)], nil
		}
		if len(p.items)-start == MaxMembers {
			return nil, ErrLimit
		}
		it, err := p.item()
		if err != nil {
			return nil, err
		}
		p.items = append(p.items, it)
		if c := p.peek(); c != ' ' && c != ')' {
			return nil, ErrSyntax
		}
	}
}

func (p *Parser) item() (Item, error) {
	v, err := p.bareItem()
	if err != nil {
		return Item{}, err
	}
	params, err := p.parameters()
	return Item{Value: v, Params: params}, err
}

func (p *Parser) parameters() (Params, error) {
	start := len(p.params)
next:
	for p.take(';') {
		p.skipSP()
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		v := Value{Kind: Boolean, num: 1}
		if p.take('=') {
			if v, err = p.bareItem(); err != nil {
				return nil, err
			}
		}
		own := p.params[start:]
		for i := range own {
			if own[i].Key == key {
				own[i].Value = v
				continue next
			}
		}
		if len(own) == MaxParams {
			return nil, ErrLimit
		}
		p.params = append(p.params, Param{key, v})
	}
	return p.params[start:len(p.params):len(p.params)], nil
}

func (p *Parser) key() (string, error) {
	start := p.pos
	if c := p.peek(); !isLower(c) && c != '*' {
		return "", ErrSyntax
	}
	for {
		c := p.peek()
		if !isLower(c) && !isDigit(c) && c != '_' && c != '-' && c != '.' && c != '*' {
			return p.in[start:p.pos], nil
		}
		p.pos++
	}
}

func (p *Parser) bareItem() (Value, error) {
	switch c := p.peek(); {
	case c == '-' || isDigit(c):
		return p.number()
	case c == '"':
		return p.str()
	case c == '*' || isAlpha(c):
		start := p.pos
		for isTokenChar(p.peek()) {
			p.pos++
		}
		return Value{Kind: Token, raw: p.in[start:p.pos]}, nil
	case c == ':':
		return p.bytes()
	case c == '?':
		p.pos++
		switch {
		case p.take('1'):
			return Value{Kind: Boolean, num: 1}, nil
		case p.take('0'):
			return Value{Kind: Boolean}, nil
		}
	case c == '@':
		p.pos++
		v, err := p.number()
		if err != nil || v.Kind != Integer {
			return Value{}, ErrSyntax
		}
		v.Kind = Date
		return v, nil
	case c == '%':
		return p.displayString()
	}
	return Value{}, ErrSyntax
}

func (p *Parser) number() (Value, error) {
	neg := p.take('-')
	var n int64
	digits := 0
	for isDigit(p.peek()) {
		if digits++; digits > 15 {
			return Value{}, ErrSyntax
		}
		n = n*10 + int64(p.in[p.pos]-'0')
		p.pos++
	}
	if digits == 0 {
		return Value{}, ErrSyntax
	}
	kind := Integer
	if p.peek() == '.' {
		if digits > 12 {
			return Value{}, ErrSyntax
		}
		p.pos++
		kind = Decimal
		frac := 0
		for isDigit(p.peek()) {
			if frac++; frac > 3 {
				return Value{}, ErrSyntax
			}
			n = n*10 + int64(p.in[p.pos]-'0')
			p.pos++
		}
		if frac == 0 {
			return Value{}, ErrSyntax
		}
		for ; frac < 3; frac++ {
			n *= 10
		}
	}
	if neg {
		n = -n
	}
	return Value{Kind: kind, num: n}, nil
}

func (p *Parser) str() (Value, error) {
	p.pos++
	start := p.pos
	escaped := false
	for !p.done() {
		c := p.in[p.pos]
		p.pos++
		switch {
		case c == '"':
			return Value{Kind: String, raw: p.in[start : p.pos-1], escaped: escaped}, nil
		case c == '\\':
			escaped = true
			if !p.take('"') && !p.take('\\') {
				return Value{}, ErrSyntax
			}
		case c < 0x20 || c > 0x7e:
			return Value{}, ErrSyntax
		}
	}
	return Value{}, ErrSyntax
}

func (p *Parser) bytes() (Value, error) {
	p.pos++
	n := strings.IndexByte(p.in[p.pos:], ':')
	if n < 0 {
		return Value{}, ErrSyntax
	}
	raw := p.in[p.pos : p.pos+n]
	p.pos += n + 1
	body := strings.TrimRight(raw, "=")
	for i := range len(body) {
		if c := body[i]; !isAlpha(c) && !isDigit(c) && c != '+' && c != '/' {
			return Value{}, ErrSyntax
		}
	}
	// RFC 9651 section 4.2.7 says not to fail on absent padding. Wrong padding
	// is still an error.
	if len(body)%4 == 1 || (len(raw) != len(body) && (len(raw)%4 != 0 || len(raw)-len(body) > 2)) {
		return Value{}, ErrSyntax
	}
	return Value{Kind: Bytes, raw: raw}, nil
}

func (p *Parser) displayString() (Value, error) {
	p.pos++
	if !p.take('"') {
		return Value{}, ErrSyntax
	}
	start := p.pos
	escaped := false
	for !p.done() {
		c := p.in[p.pos]
		p.pos++
		switch {
		case c == '"':
			raw := p.in[start : p.pos-1]
			if escaped && !utf8.ValidString(percentDecode(raw)) {
				return Value{}, ErrSyntax
			}
			return Value{Kind: DisplayString, raw: raw, escaped: escaped}, nil
		case c == '%':
			escaped = true
			if p.pos+2 > len(p.in) || !isLowerHex(p.in[p.pos]) || !isLowerHex(p.in[p.pos+1]) {
				return Value{}, ErrSyntax
			}
			p.pos += 2
		case c < 0x20 || c > 0x7e:
			return Value{}, ErrSyntax
		}
	}
	return Value{}, ErrSyntax
}

func isLower(c byte) bool    { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool    { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool    { return isLower(c | 0x20) }
func isLowerHex(c byte) bool { return isDigit(c) || (c >= 'a' && c <= 'f') }

func isTokenChar(c byte) bool {
	return isAlpha(c) || isDigit(c) || (c != 0 && strings.IndexByte("!#$%&'*+-.^_`|~:/", c) >= 0)
}

func unescape(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
		}
		b = append(b, s[i])
	}
	return string(b)
}

func percentDecode(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

func unhex(c byte) byte {
	if isDigit(c) {
		return c - '0'
	}
	return c - 'a' + 10
}

// AppendValue appends the canonical serialization of v to dst.
func AppendValue(dst []byte, v Value) []byte {
	switch v.Kind {
	case Integer:
		return strconv.AppendInt(dst, v.num, 10)
	case Date:
		return strconv.AppendInt(append(dst, '@'), v.num, 10)
	case Decimal:
		n := v.num
		if n < 0 {
			dst = append(dst, '-')
			n = -n
		}
		dst = strconv.AppendInt(dst, n/1000, 10)
		f := n % 1000
		dst = append(dst, '.', byte('0'+f/100))
		if f%100 != 0 {
			dst = append(dst, byte('0'+f/10%10))
		}
		if f%10 != 0 {
			dst = append(dst, byte('0'+f%10))
		}
		return dst
	case String:
		// The only valid escapes are the ones serialization produces, so the
		// raw form is already canonical.
		dst = append(dst, '"')
		dst = append(dst, v.raw...)
		return append(dst, '"')
	case Token:
		return append(dst, v.raw...)
	case Bytes:
		dst = append(dst, ':')
		dst = base64.StdEncoding.AppendEncode(dst, v.AppendBytes(nil))
		return append(dst, ':')
	case Boolean:
		return append(dst, '?', byte('0'+v.num))
	case DisplayString:
		const hex = "0123456789abcdef"
		dst = append(dst, '%', '"')
		s := v.Text()
		for i := range len(s) {
			if c := s[i]; c == '%' || c == '"' || c < 0x20 || c > 0x7e {
				dst = append(dst, '%', hex[c>>4], hex[c&15])
			} else {
				dst = append(dst, c)
			}
		}
		return append(dst, '"')
	}
	return dst
}

// AppendParams appends the canonical serialization of p to dst.
func AppendParams(dst []byte, p Params) []byte {
	for i := range p {
		dst = append(dst, ';')
		dst = append(dst, p[i].Key...)
		if v := p[i].Value; v.Kind != Boolean || !v.Bool() {
			dst = AppendValue(append(dst, '='), v)
		}
	}
	return dst
}

// AppendItem appends the canonical serialization of it to dst.
func AppendItem(dst []byte, it Item) []byte {
	return AppendParams(AppendValue(dst, it.Value), it.Params)
}

// AppendMember appends the canonical serialization of m's value and parameters
// to dst. It leaves out the key.
func AppendMember(dst []byte, m Member) []byte {
	if !m.IsInner {
		return AppendParams(AppendValue(dst, m.Value), m.Params)
	}
	dst = append(dst, '(')
	for i := range m.Inner {
		if i > 0 {
			dst = append(dst, ' ')
		}
		dst = AppendItem(dst, m.Inner[i])
	}
	return AppendParams(append(dst, ')'), m.Params)
}
