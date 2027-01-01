// Package jwk parses JSON Web Key Sets (RFC 7517) and computes JWK thumbprints
// (RFC 7638, and RFC 8037 appendix A.3 for Ed25519).
package jwk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"slices"
)

// Limits on a key set.
const (
	MaxSize    = 64 << 10 // bytes
	MaxKeys    = 32
	MinRSABits = 2048
	MaxRSABits = 4096
	MaxKeyID   = 256 // bytes in a kid; a longer one is ignored
)

var (
	// ErrSyntax reports data that is not a JSON Web Key Set.
	ErrSyntax = errors.New("jwk: invalid key set")
	// ErrLimit reports a key set that is too large or has too many keys.
	ErrLimit = errors.New("jwk: key set exceeds limit")
)

// Type is the kind of a usable key. Each type maps to one signature algorithm.
type Type uint8

// The supported key types.
const (
	// Unsupported marks a key that is well formed but cannot be used to verify
	// a signature here. Its type, curve, size or declared purpose is not
	// accepted.
	Unsupported Type = iota
	Ed25519
	RSA
	P256
)

// Key is a public key from a key set.
type Key struct {
	Type       Type
	Public     crypto.PublicKey // nil when Type is Unsupported
	Thumbprint string           // base64url SHA-256 thumbprint
	KeyID      string           // kid; empty when absent, or when another key in the set has it
	NotBefore  int64            // Unix seconds; math.MinInt64 when absent
	NotAfter   int64            // Unix seconds; math.MaxInt64 when absent
}

type rawKey struct {
	Kid    any      `json:"kid"` // any type, so that a bad one does not disable the key
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Nbf    *float64 `json:"nbf"`
	Exp    *float64 `json:"exp"`
}

// ParseSet parses a key set. It skips entries that are malformed and entries
// whose type has no public form, so one bad entry does not disable the others.
//
// Keys are identified by the thumbprint computed here, which is what a Web Bot
// Auth keyid must be (draft -01 section 5.2). See Index for the use of kid.
func ParseSet(data []byte) ([]Key, error) {
	if len(data) > MaxSize {
		return nil, ErrLimit
	}
	var set struct {
		Keys *[]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil || set.Keys == nil {
		return nil, ErrSyntax
	}
	if len(*set.Keys) > MaxKeys {
		return nil, ErrLimit
	}
	keys := make([]Key, 0, len(*set.Keys))
	for _, raw := range *set.Keys {
		if k, ok := parseKey(raw); ok {
			keys = append(keys, k)
		}
	}
	dropSharedKeyIDs(keys)
	return keys, nil
}

// dropSharedKeyIDs clears every kid that two different keys have, because it
// does not say which key signed.
func dropSharedKeyIDs(keys []Key) {
	first := make(map[string]string, len(keys)) // kid to thumbprint
	shared := map[string]bool{}
	for _, k := range keys {
		if t, ok := first[k.KeyID]; ok && t != k.Thumbprint {
			shared[k.KeyID] = true
		}
		first[k.KeyID] = k.Thumbprint
	}
	for i := range keys {
		if shared[keys[i].KeyID] {
			keys[i].KeyID = ""
		}
	}
}

// Index maps the values of keyid that select each key: its thumbprint, and its
// kid if no key has that as a thumbprint.
//
// Draft -01 section 5.2 allows only the thumbprint. Google's agent sends the
// kid, so accepting it departs from the draft (PLAN.md section 7).
func Index(keys []Key) map[string]*Key {
	m := make(map[string]*Key, 2*len(keys))
	for i := range keys {
		m[keys[i].Thumbprint] = &keys[i]
	}
	for i := range keys {
		if id := keys[i].KeyID; id != "" && m[id] == nil {
			m[id] = &keys[i]
		}
	}
	return m
}

func parseKey(data []byte) (Key, bool) {
	var r rawKey
	if err := json.Unmarshal(data, &r); err != nil {
		return Key{}, false
	}
	k := Key{NotBefore: math.MinInt64, NotAfter: math.MaxInt64}
	if !setTime(&k.NotBefore, r.Nbf) || !setTime(&k.NotAfter, r.Exp) {
		return Key{}, false
	}
	if kid, ok := r.Kid.(string); ok && len(kid) <= MaxKeyID {
		k.KeyID = kid
	}
	var alg []string // JWK alg values that permit the algorithm used here
	switch r.Kty {
	case "OKP":
		x, ok := decode(r.X)
		if !ok || !isName(r.Crv) {
			return Key{}, false
		}
		k.Thumbprint = thumbprint(`{"crv":"` + r.Crv + `","kty":"OKP","x":"` + r.X + `"}`)
		if r.Crv == "Ed25519" {
			if len(x) != ed25519.PublicKeySize {
				return Key{}, false
			}
			k.Type, k.Public = Ed25519, ed25519.PublicKey(x)
			alg = []string{"EdDSA", "Ed25519"}
		}
	case "EC":
		x, okX := decode(r.X)
		y, okY := decode(r.Y)
		if !okX || !okY || !isName(r.Crv) {
			return Key{}, false
		}
		k.Thumbprint = thumbprint(`{"crv":"` + r.Crv + `","kty":"EC","x":"` + r.X + `","y":"` + r.Y + `"}`)
		if r.Crv == "P-256" {
			if len(x) != 32 || len(y) != 32 {
				return Key{}, false
			}
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
			if err != nil {
				return Key{}, false
			}
			k.Type, k.Public = P256, pub
			alg = []string{"ES256"}
		}
	case "RSA":
		n, okN := decode(r.N)
		e, okE := decode(r.E)
		// RFC 7518 section 2 forbids leading zero octets in these values.
		if !okN || !okE || n[0] == 0 || e[0] == 0 {
			return Key{}, false
		}
		k.Thumbprint = thumbprint(`{"e":"` + r.E + `","kty":"RSA","n":"` + r.N + `"}`)
		exp := new(big.Int).SetBytes(e)
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
		if bits := pub.N.BitLen(); bits >= MinRSABits && bits <= MaxRSABits &&
			exp.BitLen() <= 31 && exp.Int64() >= 3 && exp.Bit(0) == 1 && pub.N.Bit(0) == 1 {
			pub.E = int(exp.Int64())
			k.Type, k.Public = RSA, pub
			alg = []string{"PS512"}
		}
	default:
		// A symmetric key must never be published, and other types have no
		// defined thumbprint here.
		return Key{}, false
	}
	if (r.Use != "" && r.Use != "sig") ||
		(r.KeyOps != nil && !slices.Contains(r.KeyOps, "verify")) ||
		(r.Alg != "" && !slices.Contains(alg, r.Alg)) {
		k.Type, k.Public = Unsupported, nil
	}
	return k, true
}

func setTime(dst *int64, v *float64) bool {
	if v == nil {
		return true
	}
	if math.Abs(*v) > 1<<53 {
		return false
	}
	*dst = int64(math.Floor(*v))
	return true
}

// decode decodes non-empty unpadded base64url. Strict decoding gives each value
// one spelling, so a key has one thumbprint.
func decode(s string) ([]byte, bool) {
	for i := range len(s) {
		if s[i] == '\r' || s[i] == '\n' { // the decoder skips these
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil && len(b) > 0
}

// isName reports whether s can be placed in a JSON string without escaping.
func isName(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') && c != '-' {
			return false
		}
	}
	return s != ""
}

func thumbprint(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// MarshalJSON encodes k's public members, kid and validity times. It fails for an
// Unsupported key, whose members are not kept.
func (k Key) MarshalJSON() ([]byte, error) {
	enc := base64.RawURLEncoding.EncodeToString
	m := map[string]any{}
	switch pub := k.Public.(type) {
	case ed25519.PublicKey:
		m["kty"], m["crv"], m["x"] = "OKP", "Ed25519", enc(pub)
	case *ecdsa.PublicKey:
		p, err := pub.Bytes()
		if err != nil {
			return nil, err
		}
		m["kty"], m["crv"], m["x"], m["y"] = "EC", "P-256", enc(p[1:33]), enc(p[33:])
	case *rsa.PublicKey:
		m["kty"], m["n"], m["e"] = "RSA", enc(pub.N.Bytes()), enc(big.NewInt(int64(pub.E)).Bytes())
	default:
		return nil, errors.New("jwk: unsupported key cannot be encoded")
	}
	if k.KeyID != "" {
		m["kid"] = k.KeyID
	}
	if k.NotBefore != math.MinInt64 {
		m["nbf"] = k.NotBefore
	}
	if k.NotAfter != math.MaxInt64 {
		m["exp"] = k.NotAfter
	}
	return json.Marshal(m)
}
