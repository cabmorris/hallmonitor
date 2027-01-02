package toml

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	got, err := Parse([]byte("# start\r\n" + `
name = "a\tb\"\\\u00e9\U0001F600" # comment
'quoted key' = 'C:\raw'
"other" = ""
n = 2_592_000
minus = -7
plus = +0
yes = true
no = false
list = [ "a", # one
  'b',

  3, [true,],
]
empty = []
date = 2026-12-23T01:01:51Z
spaced = 2026-12-23 01:01:51.056566+02:00
lower = 2026-12-23t01:01:51z

[one]
n = 1
[[many]]
n = 2
[[ "many" ]] # again
[last]
n = 3`))
	if err != nil {
		t.Fatal(err)
	}
	date := time.Date(2026, 12, 23, 1, 1, 51, 0, time.UTC)
	spaced := got["spaced"].(time.Time)
	if want := date.Add(56566*time.Microsecond - 2*time.Hour); !spaced.Equal(want) {
		t.Errorf("got %v, want %v", spaced, want)
	}
	delete(got, "spaced")
	want := Table{
		"name": "a\tb\"\\é😀", "quoted key": `C:\raw`, "other": "", "n": int64(2592000), "minus": int64(-7), "plus": int64(0),
		"yes": true, "no": false, "list": []any{"a", "b", int64(3), []any{true}}, "empty": []any{}, "date": date, "lower": date,
		"one": Table{"n": int64(1)}, "many": []Table{{"n": int64(2)}, {}}, "last": Table{"n": int64(3)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
}

func TestParseRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"junk":                "<html>",
		"no value":            "a =",
		"no key":              "= 1",
		"no equals sign":      "a 1",
		"two on a line":       "a = 1 b = 2",
		"text after a table":  "[a] b = 1",
		"key twice":           "a = 1\na = 2",
		"table twice":         "[a]\n[a]",
		"table and array":     "[a]\n[[a]]",
		"array and table":     "[[a]]\n[a]",
		"value and array":     "a = []\n[[a]]",
		"open table":          "[a\nb = 1",
		"half open table":     "[[a]\nb = 1",
		"open array":          "a = [1,",
		"no comma":            "a = [1 2]",
		"two commas":          "a = [1,,2]",
		"open string":         `a = "b`,
		"string over lines":   "a = \"b\nc\"",
		"bad escape":          `a = "\x41"`,
		"short escape":        `a = "\u12"`,
		"surrogate":           `a = "\ud800"`,
		"signed escape":       `a = "\u+041"`,
		"large escape":        `a = "\UFFFFFFFF"`,
		"control character":   "a = \"\x01\"",
		"control in comment":  "# \x00",
		"lone return":         "a = 1\rb = 2",
		"not UTF-8":           "a = \"\xff\"",
		"word":                "a = yes",
		"leading zero":        "a = 01",
		"two signs":           "a = +-1",
		"bad underscore":      "a = 1__0",
		"last underscore":     "a = 1_",
		"too large":           "a = 9223372036854775808",
		"no such day":         "a = 2026-02-30T00:00:00Z",
		"one-digit hour":      "a = 2026-02-03T1:00:00Z",
		"comma in seconds":    "a = 2026-02-03T01:00:00,5Z",
		"deep":                "a = " + strings.Repeat("[", 9) + strings.Repeat("]", 9),
		"too long":            "#" + strings.Repeat(" ", maxSize),
		"dotted key":          "a.b = 1", // the rest is valid TOML that is not supported
		"dotted table":        "[a.b]",
		"inline table":        "a = {b = 1}",
		"multi-line string":   `a = """b"""`,
		"multi-line literal":  "a = '''b'''",
		"float":               "a = 1.5",
		"exponent":            "a = 1e3",
		"infinity":            "a = inf",
		"hexadecimal":         "a = 0x1F",
		"date without offset": "a = 2026-02-03T01:00:00",
		"date without time":   "a = 2026-02-03",
	} {
		if got, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("a = 1 # c\n[[b]]\nc = [\"d\", 'e', 2026-12-23T01:01:51Z,]\n"))
	f.Add([]byte("\"\\u00e9\" = true\r\n[t]\nx = -1_0\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Parse(data)
		if err != nil {
			if got != nil {
				t.Fatal("a refused document has a result")
			}
			return
		}
		for k, v := range got {
			switch v.(type) {
			case string, int64, bool, time.Time, []any, Table, []Table:
			default:
				t.Fatalf("%q is a %T", k, v)
			}
		}
		// Comments and blank lines mean nothing.
		again, err := Parse(append([]byte("# c\n\n"), data...))
		if len(data)+5 <= maxSize && (err != nil || !reflect.DeepEqual(got, again)) {
			t.Fatalf("got %v, then %v, %v", got, again, err)
		}
	})
}
