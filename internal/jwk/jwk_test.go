package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
)

const edX = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"

func one(t *testing.T, key string) (Key, bool) {
	t.Helper()
	ks, err := ParseSet([]byte(`{"keys":[` + key + `]}`))
	if err != nil {
		t.Fatalf("%s: %v", key, err)
	}
	if len(ks) == 0 {
		return Key{}, false
	}
	return ks[0], true
}

func rsaJWK(bits int, e string) string {
	n := make([]byte, bits/8)
	for i := range n {
		n[i] = 0xff
	}
	return fmt.Sprintf(`{"kty":"RSA","e":"%s","n":"%s"}`, e, base64.RawURLEncoding.EncodeToString(n))
}

func TestThumbprints(t *testing.T) {
	data, err := os.ReadFile("../../testdata/rfc9421-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := ParseSet(data)
	if err != nil {
		t.Fatal(err)
	}
	// The second and fourth are the keyids in draft -01 appendix E. The others
	// were computed with a separate implementation.
	want := []struct {
		typ Type
		tp  string
	}{
		{RSA, "BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo"},
		{RSA, "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA"},
		{P256, "ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI"},
		{Ed25519, "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"},
	}
	if len(ks) != len(want) {
		t.Fatalf("got %d keys, want %d", len(ks), len(want))
	}
	for i, w := range want {
		if ks[i].Type != w.typ || ks[i].Thumbprint != w.tp || ks[i].Public == nil {
			t.Errorf("key %d: got type %d, thumbprint %s", i, ks[i].Type, ks[i].Thumbprint)
		}
	}
	// RFC 7638 section 3.1.
	k, ok := one(t, `{"kty":"RSA","e":"AQAB","alg":"RS256","kid":"2011-04-29","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}`)
	if !ok || k.Thumbprint != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Errorf("RFC 7638 example: got %+v", k)
	}
	if k.Type != Unsupported {
		t.Error("a key declared for RS256 must be unsupported")
	}
}

func TestUnsupported(t *testing.T) {
	ed := `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `",`
	for name, key := range map[string]string{
		"encryption use":  ed + `"use":"enc"}`,
		"sign-only ops":   ed + `"key_ops":["sign"]}`,
		"wrong alg":       ed + `"alg":"ES256"}`,
		"Ed448":           `{"kty":"OKP","crv":"Ed448","x":"` + edX + `"}`,
		"P-384":           `{"kty":"EC","crv":"P-384","x":"AAAA","y":"AAAA"}`,
		"RSA 1024":        rsaJWK(1024, "AQAB"),
		"RSA 2040":        rsaJWK(2040, "AQAB"),
		"RSA 4104":        rsaJWK(4104, "AQAB"),
		"RSA exponent 1":  rsaJWK(2048, "AQ"),
		"RSA exponent 4":  rsaJWK(2048, "BA"),
		"RSA exponent 2k": rsaJWK(2048, base64.RawURLEncoding.EncodeToString([]byte{1, 0, 0, 0, 1})),
	} {
		k, ok := one(t, key)
		if !ok || k.Type != Unsupported || k.Public != nil || len(k.Thumbprint) != 43 {
			t.Errorf("%s: got %+v, %v", name, k, ok)
		}
	}
}

func TestSupported(t *testing.T) {
	ed := `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `",`
	for name, key := range map[string]string{
		"use and ops": ed + `"use":"sig","key_ops":["verify"],"alg":"EdDSA"}`,
		"new alg":     ed + `"alg":"Ed25519"}`,
		"wrong kid":   ed + `"kid":"something else"}`,
		"RSA 2048":    rsaJWK(2048, "AQAB"),
		"RSA 4096":    rsaJWK(4096, "AQAB"),
	} {
		if k, ok := one(t, key); !ok || k.Type == Unsupported || k.Public == nil {
			t.Errorf("%s: got %+v, %v", name, k, ok)
		}
	}
}

func TestMalformedEntriesAreSkipped(t *testing.T) {
	for name, key := range map[string]string{
		"not an object":   `1`,
		"null":            `null`,
		"wrong type":      `{"kty":5}`,
		"no kty":          `{"x":"` + edX + `"}`,
		"symmetric":       `{"kty":"oct","k":"AAAA"}`,
		"missing x":       `{"kty":"OKP","crv":"Ed25519"}`,
		"short x":         `{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`,
		"padded x":        `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `="}`,
		"trailing bits":   `{"kty":"OKP","crv":"Ed25519","x":"` + edX[:42] + `t"}`,
		"newline in x":    `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `\n"}`,
		"quote in crv":    `{"kty":"OKP","crv":"a\"b","x":"` + edX + `"}`,
		"point off curve": `{"kty":"EC","crv":"P-256","x":"` + edX + `","y":"` + edX + `"}`,
		"short y":         `{"kty":"EC","crv":"P-256","x":"` + edX + `","y":"AAAA"}`,
		"leading zero n":  `{"kty":"RSA","e":"AQAB","n":"AAAA"}`,
		"missing e":       `{"kty":"RSA","n":"AQAB"}`,
		"huge exp":        `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","exp":1e300}`,
		"string nbf":      `{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","nbf":"1"}`,
	} {
		if k, ok := one(t, key); ok {
			t.Errorf("%s: got %+v, want it skipped", name, k)
		}
	}
	ks, err := ParseSet([]byte(`{"keys":[1,{"kty":"OKP","crv":"Ed25519","x":"` + edX + `"},{}]}`))
	if err != nil || len(ks) != 1 {
		t.Errorf("a good key among bad ones: got %d keys, %v", len(ks), err)
	}
}

func TestValidityTimes(t *testing.T) {
	k, _ := one(t, `{"kty":"OKP","crv":"Ed25519","x":"`+edX+`"}`)
	if k.NotBefore != math.MinInt64 || k.NotAfter != math.MaxInt64 {
		t.Errorf("absent: got %d, %d", k.NotBefore, k.NotAfter)
	}
	k, _ = one(t, `{"kty":"OKP","crv":"Ed25519","x":"`+edX+`","nbf":100,"exp":200.5}`)
	if k.NotBefore != 100 || k.NotAfter != 200 {
		t.Errorf("present: got %d, %d", k.NotBefore, k.NotAfter)
	}
}

func TestSetErrors(t *testing.T) {
	many := `{"keys":[` + strings.TrimSuffix(strings.Repeat("{},", MaxKeys+1), ",") + `]}`
	for _, tt := range []struct {
		in  string
		err error
	}{
		{"", ErrSyntax},
		{"[]", ErrSyntax},
		{"{}", ErrSyntax},
		{`{"keys":null}`, ErrSyntax},
		{`{"keys":{}}`, ErrSyntax},
		{`{"keys":[]} x`, ErrSyntax},
		{many, ErrLimit},
		{strings.Repeat(" ", MaxSize+1), ErrLimit},
		{`{"keys":[]}`, nil},
	} {
		if _, err := ParseSet([]byte(tt.in)); !errors.Is(err, tt.err) {
			t.Errorf("%.40q: got %v, want %v", tt.in, err, tt.err)
		}
	}
}

func FuzzParseSet(f *testing.F) {
	for _, name := range []string{"rfc9421-keys.json"} {
		data, err := os.ReadFile("../../testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + edX + `","nbf":1,"exp":2e3,"use":"sig"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ks, err := ParseSet(data)
		if err != nil {
			return
		}
		if len(ks) > MaxKeys {
			t.Fatalf("%d keys", len(ks))
		}
		for _, k := range ks {
			if len(k.Thumbprint) != 43 || (k.Public == nil) != (k.Type == Unsupported) {
				t.Fatalf("inconsistent key %+v", k)
			}
		}
	})
}

func BenchmarkParseSetP256(b *testing.B) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	p, err := priv.PublicKey.Bytes()
	if err != nil {
		b.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	data := fmt.Appendf(nil, `{"keys":[{"kty":"EC","crv":"P-256","x":"%s","y":"%s"}]}`, enc(p[1:33]), enc(p[33:]))
	b.ReportAllocs()
	for b.Loop() {
		if ks, err := ParseSet(data); err != nil || len(ks) != 1 {
			b.Fatal(err)
		}
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	data, err := os.ReadFile("../../testdata/rfc9421-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseSet(data)
	if err != nil {
		t.Fatal(err)
	}
	keys[0].NotBefore, keys[0].NotAfter, keys[0].Label = 100, 200, `a "label"`
	out, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseSet(out)
	if err != nil || !reflect.DeepEqual(again, keys) {
		t.Errorf("got %+v, %v\nwant %+v", again, err, keys)
	}
	if _, err := json.Marshal(Key{}); err == nil {
		t.Error("encoded an unsupported key")
	}
}

func TestIndex(t *testing.T) {
	key := func(seed byte, kid string) string {
		x := make([]byte, 32)
		x[0] = seed
		return `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(x) + `"` + kid + `}`
	}
	tp := func(seed byte) string { k, _ := one(t, key(seed, "")); return k.Thumbprint }
	for name, tt := range map[string]struct {
		keys []string
		want map[string]string // key ID to thumbprint, besides the thumbprints
	}{
		"short labels":          {[]string{key(1, `,"kid":"DYiMjA"`), key(2, `,"kid":"mhxuPw"`)}, map[string]string{"DYiMjA": tp(1), "mhxuPw": tp(2)}},
		"no label":              {[]string{key(1, ""), key(2, `,"kid":""`)}, nil},
		"label is a thumbprint": {[]string{key(1, `,"kid":"`+tp(1)+`"`)}, nil},
		"shared label":          {[]string{key(1, `,"kid":"a"`), key(2, `,"kid":"a"`), key(3, `,"kid":"a"`), key(1, `,"kid":"a"`)}, nil},
		"same key twice":        {[]string{key(1, `,"kid":"a"`), key(1, `,"kid":"a"`)}, map[string]string{"a": tp(1)}},
		"another's thumbprint":  {[]string{key(1, `,"kid":"`+tp(2)+`"`), key(2, "")}, nil},
		"not text":              {[]string{key(1, `,"kid":7`), key(2, `,"kid":{"a":1}`), key(3, `,"kid":null`)}, nil},
		"too long":              {[]string{key(1, `,"kid":"`+strings.Repeat("a", maxLabel+1)+`"`)}, nil},
	} {
		keys, err := ParseSet([]byte(`{"keys":[` + strings.Join(tt.keys, ",") + `]}`))
		if err != nil || len(keys) != len(tt.keys) {
			t.Fatalf("%s: got %d keys, %v", name, len(keys), err)
		}
		want := map[string]string{}
		for _, k := range keys {
			want[k.Thumbprint] = k.Thumbprint
		}
		for id, t := range tt.want {
			want[id] = t
		}
		got := map[string]string{}
		for id, k := range Index(keys) {
			got[id] = k.Thumbprint
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}
