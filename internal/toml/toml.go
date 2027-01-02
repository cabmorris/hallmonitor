// Package toml reads the part of TOML 1.0 that SAIL files use.
//
// It refuses a whole document that has anything else, so that a file is never
// half read. Not supported: dotted keys, inline tables, multi-line strings,
// floats, integers that are not decimal, and dates without an offset.
//
// The input comes from another site, so it can be anything.
package toml

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxSize  = 512 << 10 // the limit for SAIL files
	maxDepth = 8         // arrays within arrays
)

// Table maps each key to a string, int64, bool, time.Time, []any, Table or
// []Table. An array is []any. Only [[name]] headers make a []Table.
type Table map[string]any

type parser struct {
	s    string
	i    int
	line int
}

// Parse reads a document.
func Parse(data []byte) (Table, error) {
	if len(data) > maxSize {
		return nil, errors.New("toml: the document is too large")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("toml: the document is not UTF-8")
	}
	p := &parser{s: string(data), line: 1}
	root, err := p.document()
	if err != nil {
		return nil, fmt.Errorf("toml: line %d: %w", p.line, err)
	}
	return root, nil
}

func (p *parser) document() (Table, error) {
	root := Table{}
	current := root
	for {
		if err := p.skip(); err != nil {
			return nil, err
		}
		if p.i == len(p.s) {
			return root, nil
		}
		var err error
		if p.s[p.i] == '[' {
			current, err = p.header(root)
		} else {
			err = p.pair(current)
		}
		if err == nil {
			err = p.endLine()
		}
		if err != nil {
			return nil, err
		}
	}
}

// header reads [name] or [[name]] and returns the new table.
func (p *parser) header(root Table) (Table, error) {
	p.i++
	many := p.eat('[')
	p.space()
	name, err := p.key()
	if err != nil {
		return nil, err
	}
	p.space()
	if !p.eat(']') || (many && !p.eat(']')) {
		return nil, errors.New("want ] after a table name")
	}
	t := Table{}
	old, exists := root[name]
	if !many {
		if exists {
			return nil, fmt.Errorf("%q is defined twice", name)
		}
		root[name] = t
		return t, nil
	}
	list, ok := old.([]Table)
	if exists && !ok {
		return nil, fmt.Errorf("%q is defined twice", name)
	}
	root[name] = append(list, t)
	return t, nil
}

func (p *parser) pair(t Table) error {
	name, err := p.key()
	if err != nil {
		return err
	}
	p.space()
	if !p.eat('=') {
		return errors.New("want = after a key")
	}
	p.space()
	v, err := p.value(0)
	if err != nil {
		return err
	}
	if _, exists := t[name]; exists {
		return fmt.Errorf("%q is defined twice", name)
	}
	t[name] = v
	return nil
}

func (p *parser) key() (string, error) {
	switch p.peek() {
	case '"', '\'':
		return p.str()
	}
	start := p.i
	for isBare(p.peek()) {
		p.i++
	}
	if p.i == start {
		return "", errors.New("want a key")
	}
	return p.s[start:p.i], nil
}

func isBare(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c) || c == '-' || c == '_'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *parser) value(depth int) (any, error) {
	switch c := p.peek(); {
	case c == '"' || c == '\'':
		return p.str()
	case c == '[':
		return p.array(depth)
	case isDigit(c) || c == '+' || c == '-':
		return p.number()
	}
	start := p.i
	for isBare(p.peek()) {
		p.i++
	}
	switch p.s[start:p.i] {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return nil, errors.New("unsupported value")
}

func (p *parser) array(depth int) (any, error) {
	if depth == maxDepth {
		return nil, errors.New("arrays are nested too deeply")
	}
	p.i++
	out := []any{}
	for {
		if err := p.skip(); err != nil {
			return nil, err
		}
		if p.eat(']') {
			return out, nil
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		if err := p.skip(); err != nil {
			return nil, err
		}
		if !p.eat(',') && p.peek() != ']' {
			return nil, errors.New("want , or ] in an array")
		}
	}
}

// number reads an integer or a date with an offset.
func (p *parser) number() (any, error) {
	start := p.i
	for c := p.peek(); isBare(c) || c == '+' || c == '.' || c == ':'; c = p.peek() {
		p.i++
	}
	// A space can separate the date from the time.
	if p.i-start == 10 && p.s[start+4] == '-' && p.i+1 < len(p.s) && p.s[p.i] == ' ' && isDigit(p.s[p.i+1]) {
		p.i++
		for c := p.peek(); isBare(c) || c == '+' || c == '.' || c == ':'; c = p.peek() {
			p.i++
		}
	}
	text := p.s[start:p.i]
	if len(text) > 10 && text[4] == '-' {
		return date(text)
	}
	return integer(text)
}

// date reads an RFC 3339 timestamp. TOML allows a space or a lowercase t, and
// time.Parse allows a one-digit hour and a comma, which TOML does not.
func date(text string) (any, error) {
	if c := text[10]; c != 'T' && c != 't' && c != ' ' {
		return nil, errors.New("invalid date")
	}
	if len(text) < len("2006-01-02T15:04:05Z") || text[13] != ':' {
		return nil, errors.New("invalid date")
	}
	d, err := time.Parse(time.RFC3339Nano, text[:10]+"T"+strings.ToUpper(text[11:]))
	if err != nil {
		return nil, errors.New("invalid date, or one without an offset")
	}
	return d, nil
}

func integer(text string) (any, error) {
	digits := strings.TrimLeft(text, "+-")
	if len(text)-len(digits) > 1 || digits == "" || (len(digits) > 1 && digits[0] == '0') {
		return nil, errors.New("invalid number")
	}
	for i := range len(digits) {
		// An underscore needs a digit on both sides.
		if c := digits[i]; !isDigit(c) &&
			(c != '_' || i == 0 || i == len(digits)-1 || !isDigit(digits[i-1]) || !isDigit(digits[i+1])) {
			return nil, errors.New("unsupported number")
		}
	}
	n, err := strconv.ParseInt(strings.ReplaceAll(text, "_", ""), 10, 64)
	if err != nil {
		return nil, errors.New("the number is too large")
	}
	return n, nil
}

// str reads a string in double quotes, with escapes, or in single quotes.
func (p *parser) str() (string, error) {
	quote := p.s[p.i]
	if strings.HasPrefix(p.s[p.i:], strings.Repeat(string(quote), 3)) {
		return "", errors.New("unsupported multi-line string")
	}
	p.i++
	start := p.i
	var b strings.Builder
	for p.i < len(p.s) {
		switch c := p.s[p.i]; {
		case c == quote:
			b.WriteString(p.s[start:p.i])
			p.i++
			return b.String(), nil
		case isControl(c):
			return "", errors.New("control character in a string")
		case c == '\\' && quote == '"':
			b.WriteString(p.s[start:p.i])
			p.i++
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			b.WriteRune(r)
			start = p.i
		default:
			p.i++
		}
	}
	return "", errors.New("the string has no end")
}

func (p *parser) escape() (rune, error) {
	c := p.peek()
	p.i++
	switch c {
	case 'b':
		return '\b', nil
	case 't':
		return '\t', nil
	case 'n':
		return '\n', nil
	case 'f':
		return '\f', nil
	case 'r':
		return '\r', nil
	case '"', '\\':
		return rune(c), nil
	case 'u', 'U':
		size := 4
		if c == 'U' {
			size = 8
		}
		if p.i+size > len(p.s) {
			break
		}
		n, err := strconv.ParseUint(p.s[p.i:p.i+size], 16, 32)
		if err != nil || n > utf8.MaxRune || !utf8.ValidRune(rune(n)) {
			break
		}
		p.i += size
		return rune(n), nil
	}
	return 0, errors.New("invalid escape")
}

// isControl reports whether c is not allowed in strings and comments.
func isControl(c byte) bool { return c < 0x20 && c != '\t' || c == 0x7f }

// peek returns the next byte, or 0 at the end. A zero byte is never valid.
func (p *parser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *parser) eat(c byte) bool {
	if p.i < len(p.s) && p.s[p.i] == c {
		p.i++
		return true
	}
	return false
}

func (p *parser) space() {
	for p.peek() == ' ' || p.peek() == '\t' {
		p.i++
	}
}

// newline reads a line end, if there is one.
func (p *parser) newline() bool {
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i++
	}
	if p.eat('\n') {
		p.line++
		return true
	}
	return false
}

func (p *parser) comment() error {
	if !p.eat('#') {
		return nil
	}
	for p.i < len(p.s) && p.s[p.i] != '\n' && !strings.HasPrefix(p.s[p.i:], "\r\n") {
		if isControl(p.s[p.i]) {
			return errors.New("control character in a comment")
		}
		p.i++
	}
	return nil
}

// skip passes over space, comments and line ends.
func (p *parser) skip() error {
	for {
		p.space()
		if err := p.comment(); err != nil {
			return err
		}
		if !p.newline() {
			return nil
		}
	}
}

// endLine requires the end of the line after a header or a value.
func (p *parser) endLine() error {
	p.space()
	if err := p.comment(); err != nil {
		return err
	}
	if p.i < len(p.s) && !p.newline() {
		return errors.New("unexpected text after a value")
	}
	return nil
}
