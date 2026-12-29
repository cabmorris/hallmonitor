package sigbase

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/cabmorris/hallmonitor/internal/sfv"
)

func build(m *Message, input string) (string, error) {
	var p sfv.Parser
	ms, err := p.Dictionary([]string{input})
	if err != nil {
		return "", err
	}
	var b Builder
	out, err := b.Append(nil, m, ms[0])
	return string(out), err
}

type vector struct {
	Name, Base string
	Headers    map[string]string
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

func TestDraftVectors(t *testing.T) {
	var file struct {
		Requests  []vector
		Directory struct {
			Authority string
			vector
		}
	}
	readJSON(t, "draft-01.json", &file)
	if len(file.Requests) != 4 {
		t.Fatalf("got %d request vectors, want 4", len(file.Requests))
	}
	for _, v := range file.Requests {
		m := Message{Authority: "example.com", Header: http.Header{}}
		for k, val := range v.Headers {
			m.Header.Set(k, val)
		}
		if got, err := build(&m, v.Headers["Signature-Input"]); err != nil || got != v.Base {
			t.Errorf("%s: got %v\n%s\nwant\n%s", v.Name, err, got, v.Base)
		}
	}
	d := file.Directory
	m := Message{Header: http.Header{}, Status: 200, Request: &Message{Authority: d.Authority}}
	m.Header.Set("Content-Digest", d.Headers["Content-Digest"])
	if got, err := build(&m, d.Headers["Signature-Input"]); err != nil || got != d.Base {
		t.Errorf("E.2.3: got %v\n%s\nwant\n%s", err, got, d.Base)
	}
}

func TestRFC9421Vectors(t *testing.T) {
	var file struct {
		Method, Authority, Target string
		Headers                   map[string]string
		Vectors                   []vector
	}
	readJSON(t, "rfc9421.json", &file)
	r := httptest.NewRequest(file.Method, file.Target, nil)
	r.Host = file.Authority
	for k, v := range file.Headers {
		r.Header.Set(k, v)
	}
	n := 0
	for _, v := range file.Vectors {
		if v.Name == "B.2.4" { // a response, which internal/verify checks
			continue
		}
		n++
		m := FromRequest(r, "https", file.Authority)
		if got, err := build(&m, v.Headers["Signature-Input"]); err != nil || got != v.Base {
			t.Errorf("%s: got %v\n%s\nwant\n%s", v.Name, err, got, v.Base)
		}
	}
	if n != 4 {
		t.Fatalf("ran %d vectors, want 4", n)
	}
}

func testMessage() *Message {
	return &Message{
		Method: "GET", Scheme: "https", Authority: "a.test", Host: "A.test",
		Target: "/p%20q?a=1&b=x+y%2fz&b2=%C3%A7~&dup=1&dup=2&bad=%ff&e=&%7a=k&r=100%", Path: "/p%20q",
		Query: "a=1&b=x+y%2fz&b2=%C3%A7~&dup=1&dup=2&bad=%ff&e=&%7a=k&r=100%", HasQuery: true,
		Header: http.Header{
			"X-Two":     {" one ", "two\t"},
			"X-Empty":   {""},
			"X-Dict":    {"a=1.0,  b=(x   y);q", `c;z=":"`},
			"X-Bad":     {"A B,,"},
			"X-Utf8":    {"é"},
			"Signature": {"s=:aGk:,  t"},
		},
	}
}

func TestComponents(t *testing.T) {
	m := testMessage()
	for id, want := range map[string]string{
		`"@method"`:                "GET",
		`"@scheme"`:                "https",
		`"@authority"`:             "a.test",
		`"@target-uri"`:            "https://a.test" + m.Target,
		`"@request-target"`:        m.Target,
		`"@path"`:                  "/p%20q",
		`"@query"`:                 "?" + m.Query,
		`"@query-param";name="a"`:  "1",
		`"@query-param";name="b"`:  "x%20y%2Fz",
		`"@query-param";name="b2"`: "%C3%A7%7E",
		`"@query-param";name="e"`:  "",
		`"@query-param";name="z"`:  "k",
		`"@query-param";name="r"`:  "100%25",
		`"host"`:                   "A.test",
		`"x-two"`:                  "one, two",
		`"x-two";bs`:               ":b25l:, :dHdv:",
		`"x-empty"`:                "",
		`"x-dict"`:                 `a=1.0,  b=(x   y);q, c;z=":"`,
		`"x-dict";key="a"`:         "1.0",
		`"x-dict";key="b"`:         "(x y);q",
		`"x-dict";key="c"`:         `?1;z=":"`,
		`"signature";sf`:           "s=:aGk=:, t",
		`"signature";key="s"`:      ":aGk=:",
	} {
		got, err := build(m, "s=("+id+");created=1")
		if want = id + ": " + want + "\n\"@signature-params\": (" + id + ");created=1"; err != nil || got != want {
			t.Errorf("%s: got %v\n%s\nwant\n%s", id, err, got, want)
		}
	}
}

func TestComponentErrors(t *testing.T) {
	for _, tt := range []struct {
		list string
		err  error
	}{
		{`"@method" "@method"`, ErrMalformed},
		{`"x-dict";key="a";sf "x-dict";sf;key="a"`, ErrMalformed},
		{`token`, ErrMalformed},
		{`"X-Two"`, ErrMalformed},
		{`""`, ErrMalformed},
		{`"x-two";bs;sf`, ErrMalformed},
		{`"x-dict";key=a`, ErrMalformed},
		{`"x-bad";key="a"`, ErrMalformed},
		{`"x-utf8"`, ErrMalformed},
		{`"@query-param";name="dup"`, ErrMalformed},
		{`"x-none"`, ErrMissing},
		{`"x-dict";key="none"`, ErrMissing},
		{`"@query-param";name="none"`, ErrMissing},
		{`"@query-param";name="bad" "@query-param";name="none"`, ErrMalformed},
		{`"@query-param"`, ErrUnsupported},
		{`"@path";name="a"`, ErrUnsupported},
		{`"x-two";name="a"`, ErrUnsupported},
		{`"@status"`, ErrUnsupported},
		{`"@signature-params"`, ErrUnsupported},
		{`"@unknown"`, ErrUnsupported},
		{`"@authority";req`, ErrUnsupported},
		{`"@authority";sf`, ErrUnsupported},
		{`"x-two";tr`, ErrUnsupported},
		{`"x-two";new`, ErrUnsupported},
		{`"x-two";bs=?0`, ErrUnsupported},
		{`"x-two";sf`, ErrUnsupported},
	} {
		if got, err := build(testMessage(), "s=("+tt.list+")"); !errors.Is(err, tt.err) {
			t.Errorf("%s: got %v, want %v\n%s", tt.list, err, tt.err, got)
		}
	}
	if _, err := build(testMessage(), "s=1"); !errors.Is(err, ErrMalformed) {
		t.Errorf("not an inner list: got %v", err)
	}
	response := &Message{Header: http.Header{}, Status: 200, Request: testMessage()}
	if _, err := build(response, `s=("@method")`); !errors.Is(err, ErrUnsupported) {
		t.Errorf("request component of a response: got %v", err)
	}
}

// A line break in a value would let it imitate another component's line.
func TestInjection(t *testing.T) {
	m := testMessage()
	m.Header["X-Two"] = []string{"a\n\"@method\": POST"}
	if _, err := build(m, `s=("x-two")`); !errors.Is(err, ErrMalformed) {
		t.Errorf("header: got %v", err)
	}
	m.Path = "/\n"
	if _, err := build(m, `s=("@path")`); !errors.Is(err, ErrMalformed) {
		t.Errorf("path: got %v", err)
	}
}

func TestWorkLimit(t *testing.T) {
	m := testMessage()
	big := strings.Repeat("x", MaxWork+1)
	m.Header["X-Big"] = []string{big}
	m.Query = "a=" + big
	many := `"@query-param";name="a"`
	for _, list := range []string{`"x-big"`, `"x-big";bs`, `"@query"`, many} {
		if _, err := build(m, "s=("+list+")"); !errors.Is(err, ErrLimit) {
			t.Errorf("%s: got %v, want ErrLimit", list, err)
		}
	}
	// Each component is small, but every one parses the whole header again.
	var list strings.Builder
	var dict strings.Builder
	for i := range 100 {
		k := string([]byte{'a' + byte(i/26), 'a' + byte(i%26)})
		list.WriteString(`"x-dict";key="` + k + `" `)
		dict.WriteString(k + `="` + strings.Repeat("v", 60) + `",`)
	}
	m.Header["X-Dict"] = []string{strings.TrimSuffix(dict.String(), ",")}
	if _, err := build(m, "s=("+list.String()+")"); !errors.Is(err, ErrLimit) {
		t.Errorf("repeated parsing: got %v, want ErrLimit", err)
	}
}

func TestFromRequest(t *testing.T) {
	for _, tt := range []struct{ target, path, query, uri string }{
		{"/a%2Fb?x=1", "/a%2Fb", "x=1", "https://h.test/a%2Fb?x=1"},
		{"/a?", "/a", "", "https://h.test/a?"},
		{"/", "/", "", "https://h.test/"},
		{"http://h.test/p?q", "/p", "q", "https://h.test/p?q"},
		{"http://h.test?q", "/", "q", "https://h.test/?q"},
		{"http://h.test", "/", "", "https://h.test/"},
		{"*", "/", "", "https://h.test/"},
	} {
		m := FromRequest(&http.Request{RequestURI: tt.target}, "https", "h.test")
		if m.Path != tt.path || m.Query != tt.query || m.Method != "GET" {
			t.Errorf("%s: got path %q, query %q, method %q", tt.target, m.Path, m.Query, m.Method)
		}
		if got, _ := build(&m, `s=("@target-uri")`); !strings.HasPrefix(got, `"@target-uri": `+tt.uri+"\n") {
			t.Errorf("%s: got %s", tt.target, got)
		}
	}
	r, _ := http.NewRequest("GET", "https://h.test/c?d", nil) // no RequestURI
	if m := FromRequest(r, "https", "h.test"); m.Path != "/c" || m.Query != "d" {
		t.Errorf("client request: got %+v", m)
	}
}

func TestNormalizeAuthority(t *testing.T) {
	for _, tt := range []struct{ host, scheme, want string }{
		{"A.Test", "https", "a.test"},
		{"a.test:443", "https", "a.test"},
		{"a.test:80", "http", "a.test"},
		{"a.test:80", "https", "a.test:80"},
		{"a.test:8443", "https", "a.test:8443"},
		{"[::1]:443", "https", "[::1]"},
	} {
		if got := NormalizeAuthority(tt.host, tt.scheme); got != tt.want {
			t.Errorf("%s %s: got %s, want %s", tt.scheme, tt.host, got, tt.want)
		}
	}
}

// FuzzAppend checks that every covered component produces exactly one line.
func FuzzAppend(f *testing.F) {
	f.Add(`("@method" "x-two";bs "@query-param";name="b");created=1`, "/p?b=%20+", "a=1")
	f.Add(`("x-dict";key="a" "@target-uri" "x-dict";sf)`, "http://h/p", `a=("b");c`)
	f.Fuzz(func(t *testing.T, list, target, header string) {
		var p sfv.Parser
		ms, err := p.Dictionary([]string{"s=" + list})
		if err != nil || len(ms) != 1 {
			return
		}
		m := FromRequest(&http.Request{RequestURI: target, Header: http.Header{"X-Dict": {header}, "X-Two": {header, target}}}, "https", "h")
		var b Builder
		out, err := b.Append(nil, &m, ms[0])
		if err != nil {
			return
		}
		if n := strings.Count(string(out), "\n"); n != len(ms[0].Inner) {
			t.Fatalf("%d components gave %d lines:\n%s", len(ms[0].Inner), n+1, out)
		}
	})
}
