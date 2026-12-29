package sfv

import (
	"errors"
	"strings"
	"testing"
)

func serializeDict(ms []Member) string {
	var b []byte
	for i, m := range ms {
		if i > 0 {
			b = append(b, ", "...)
		}
		b = append(b, m.Key...)
		if !m.IsInner && m.Value.Bool() {
			b = AppendParams(b, m.Params)
			continue
		}
		b = AppendMember(append(b, '='), m)
	}
	return string(b)
}

func TestDictionary(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want string
	}{
		{"absent", nil, ""},
		{"empty", []string{""}, ""},
		{"spaces only", []string{"   "}, ""},
		{"string", []string{`sig1="https://a.test"`}, `sig1="https://a.test"`},
		{"flag", []string{`a, b;x;y=2, c=?0`}, `a, b;x;y=2, c=?0`},
		{"explicit true", []string{`a=?1;b=?1`}, `a;b`},
		{"tabs around comma", []string{"a=1\t ,\t b=2"}, "a=1, b=2"},
		{"surrounding spaces", []string{"  a=1  "}, "a=1"},
		{"inner list", []string{`s=(  "a";k="v"   "b" );created=1;tag="t"`}, `s=("a";k="v" "b");created=1;tag="t"`},
		{"empty inner list", []string{`s=( )`}, `s=()`},
		{"two lines", []string{`a=1`, `b=2`}, `a=1, b=2`},
		{"last duplicate wins in place", []string{`a=1, b=2, a=3`}, `a=3, b=2`},
		{"duplicate params", []string{`a=1;x=1;y=2;x=3`}, `a=1;x=3;y=2`},
		{"space before param", []string{`a=1;  x=1`}, `a=1;x=1`},
		{"key characters", []string{`*a_-.*9=1`}, `*a_-.*9=1`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p Parser
			got, err := p.Dictionary(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if s := serializeDict(got); s != tt.want {
				t.Errorf("got %s, want %s", s, tt.want)
			}
		})
	}
}

func TestDictionaryErrors(t *testing.T) {
	for _, in := range []string{
		"a=1,", "a=1, ", ",a=1", "a=1 b=2", "A=1", "1a=1", "=1", "a=", "a=(", `a=("x"`,
		`a=("x""y")`, "a=(\"x\"\t\"y\")", "a=1 ;b", "a;", "a=1;B=2", "\ta=1", "a=1\t\x00", "a=(1);",
		"a=((1))", "a=1;x=(1)",
	} {
		var p Parser
		if _, err := p.Dictionary([]string{in}); !errors.Is(err, ErrSyntax) {
			t.Errorf("%q: got %v, want ErrSyntax", in, err)
		}
	}
}

func TestItem(t *testing.T) {
	tests := []struct {
		in   string
		kind Kind
		want string // canonical form
	}{
		{"0", Integer, "0"},
		{"-0", Integer, "0"},
		{"007", Integer, "7"},
		{"-999999999999999", Integer, "-999999999999999"},
		{"1.0", Decimal, "1.0"},
		{"1.50", Decimal, "1.5"},
		{"-0.125", Decimal, "-0.125"},
		{"0.005", Decimal, "0.005"},
		{"999999999999.999", Decimal, "999999999999.999"},
		{`""`, String, `""`},
		{`"a\"b\\c"`, String, `"a\"b\\c"`},
		{"*tok/en:x", Token, "*tok/en:x"},
		{"::", Bytes, "::"},
		{":aGk=:", Bytes, ":aGk=:"},
		{":aGk:", Bytes, ":aGk=:"},
		{":aGl=:", Bytes, ":aGk=:"}, // non-zero pad bits
		{"?1", Boolean, "?1"},
		{"?0;a", Boolean, "?0;a"},
		{"@1659578233", Date, "@1659578233"},
		{"@-1", Date, "@-1"},
		{`%"f%c3%bc%61"`, DisplayString, `%"f%c3%bca"`},
		{" 1 ", Integer, "1"},
	}
	for _, tt := range tests {
		var p Parser
		it, err := p.Item([]string{tt.in})
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if got := string(AppendItem(nil, it)); it.Value.Kind != tt.kind || got != tt.want {
			t.Errorf("%s: got kind %d %s, want kind %d %s", tt.in, it.Value.Kind, got, tt.kind, tt.want)
		}
	}
}

func TestItemErrors(t *testing.T) {
	for _, in := range []string{
		"", " ", "-", "--1", "1000000000000000", "1.", ".1", "1.0000", "1234567890123.0", "1.2.3",
		`"`, `"a`, `"a\`, `"a\n"`, "\"\x7f\"", "\"\n\"", "\"\u00e9\"",
		":a", ":a:", ":a===:", ":aG=k:", ":aGk==:", ":aGk =:", ":aGk-:", ":aG\nk:",
		"?", "?2", "?true", "@", "@1.5", "@a", `%`, `%a"`, `%"%C3%BC"`, `%"%c3"`, `%"%f"`, `%"a`,
		"1 2", "{", "é", "a,b", "\x00",
	} {
		var p Parser
		if _, err := p.Item([]string{in}); !errors.Is(err, ErrSyntax) {
			t.Errorf("%q: got %v, want ErrSyntax", in, err)
		}
	}
}

func TestAccessors(t *testing.T) {
	var p Parser
	ms, err := p.Dictionary([]string{`a="x\"y", b=tok, c=:aGk=:, d=5, e, f=%"%c3%bc", g=1.5`})
	if err != nil {
		t.Fatal(err)
	}
	if got := ms[0].Value.Text(); got != `x"y` {
		t.Errorf("string: %q", got)
	}
	if got := ms[1].Value.Text(); got != "tok" {
		t.Errorf("token: %q", got)
	}
	if got := string(ms[2].Value.AppendBytes(nil)); got != "hi" {
		t.Errorf("bytes: %q", got)
	}
	if ms[3].Value.Int() != 5 || ms[6].Value.Int() != 0 {
		t.Error("Int")
	}
	if !ms[4].Value.Bool() || ms[3].Value.Bool() {
		t.Error("Bool")
	}
	if got := ms[5].Value.Text(); got != "ü" {
		t.Errorf("display string: %q", got)
	}
	if ms[3].Value.Text() != "" || ms[3].Value.AppendBytes(nil) != nil {
		t.Error("accessors for other kinds must return zero values")
	}
}

func keys(n int, sep, suffix string) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteByte(byte('a' + i%26))
		b.WriteByte(byte('a' + i/26))
		b.WriteString(suffix)
	}
	return b.String()
}

func TestLimits(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   []string
		err  error
	}{
		{"input at limit", []string{`a="` + strings.Repeat("x", MaxInput-4) + `"`}, nil},
		{"input over limit", []string{`a="` + strings.Repeat("x", MaxInput-3) + `"`}, ErrLimit},
		{"lines over limit", []string{`a="` + strings.Repeat("x", MaxInput-8) + `"`, "bb=1"}, ErrLimit},
		{"many empty lines", make([]string, MaxInput), ErrLimit},
		{"members at limit", []string{keys(MaxMembers, ",", "")}, nil},
		{"members over limit", []string{keys(MaxMembers+1, ",", "")}, ErrLimit},
		{"items at limit", []string{"a=(" + keys(MaxMembers, " ", "") + ")"}, nil},
		{"items over limit", []string{"a=(" + keys(MaxMembers+1, " ", "") + ")"}, ErrLimit},
		{"params at limit", []string{"a;" + keys(MaxParams, ";", "")}, nil},
		{"params over limit", []string{"a;" + keys(MaxParams+1, ";", "")}, ErrLimit},
	} {
		var p Parser
		if _, err := p.Dictionary(tt.in); !errors.Is(err, tt.err) {
			t.Errorf("%s: got %v, want %v", tt.name, err, tt.err)
		}
	}
}

func TestReuse(t *testing.T) {
	var p Parser
	if _, err := p.Dictionary([]string{`a=("x";k=1 "y");z=1, b=2`}); err != nil {
		t.Fatal(err)
	}
	p.Reset()
	ms, err := p.Dictionary([]string{`c=("q");n=3`})
	if err != nil {
		t.Fatal(err)
	}
	if got := serializeDict(ms); got != `c=("q");n=3` {
		t.Errorf("got %s", got)
	}
}

// The headers of draft-ietf-webbotauth-httpsig-protocol-01 appendix E.2.1.
var (
	benchAgent = []string{`sig2="https://signature-agent.test"`}
	benchInput = []string{`sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"`}
	benchSig   = []string{`sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:`}
)

func parseRequest(p *Parser, buf []byte) ([]byte, error) {
	if _, err := p.Dictionary(benchAgent); err != nil {
		return buf, err
	}
	ms, err := p.Dictionary(benchInput)
	if err != nil {
		return buf, err
	}
	buf = AppendMember(buf[:0], ms[0])
	if ms, err = p.Dictionary(benchSig); err != nil {
		return buf, err
	}
	buf = ms[0].Value.AppendBytes(buf)
	p.Reset()
	return buf, nil
}

func TestZeroAlloc(t *testing.T) {
	var p Parser
	buf := make([]byte, 0, 1024)
	n := testing.AllocsPerRun(100, func() {
		var err error
		if buf, err = parseRequest(&p, buf); err != nil {
			t.Fatal(err)
		}
	})
	if n != 0 {
		t.Errorf("got %v allocations per request, want 0", n)
	}
}

func BenchmarkParseRequest(b *testing.B) {
	var p Parser
	buf := make([]byte, 0, 1024)
	b.ReportAllocs()
	for b.Loop() {
		var err error
		if buf, err = parseRequest(&p, buf); err != nil {
			b.Fatal(err)
		}
	}
}

// FuzzParse checks that parsing never panics and that serialization is a fixed
// point: parsing canonical output yields the same output.
func FuzzParse(f *testing.F) {
	f.Add(benchAgent[0], "")
	f.Add(benchInput[0], benchSig[0])
	f.Add(`a=1.50;b, c=%"f%c3%bc"`, `d=(@1 ?0 tok "x\"y")`)
	f.Fuzz(func(t *testing.T, a, b string) {
		lines := []string{a}
		if b != "" {
			lines = append(lines, b)
		}
		var p, q Parser
		if ms, err := p.Dictionary(lines); err == nil {
			s := serializeDict(ms)
			again, err := q.Dictionary([]string{s})
			if errors.Is(err, ErrLimit) {
				return // canonical spacing or padding can lengthen the input
			}
			if err != nil {
				t.Fatalf("canonical form %q does not parse: %v", s, err)
			}
			if s2 := serializeDict(again); s2 != s {
				t.Fatalf("not a fixed point: %q then %q", s, s2)
			}
		}
		if it, err := p.Item(lines); err == nil {
			s := string(AppendItem(nil, it))
			it2, err := q.Item([]string{s})
			if errors.Is(err, ErrLimit) {
				return
			}
			if err != nil || string(AppendItem(nil, it2)) != s {
				t.Fatalf("item %q does not round-trip: %v", s, err)
			}
			_ = it.Value.Text()
		}
	})
}
