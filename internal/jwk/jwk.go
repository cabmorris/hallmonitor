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
	maxLabel   = 256 // bytes in a kid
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
	Label      string           // the kid member, which the operator chooses; may be empty
	NotBefore  int64            // Unix seconds; math.MinInt64 when absent
	NotAfter   int64            // Unix seconds; math.MaxInt64 when absent
}

type rawKey struct {
	Kty    string   `json:"kty"`
	Kid    any      `json:"kid"` // a kid of another type does not spoil the key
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
// A key is identified by the thumbprint computed here, and its kid is only a
// label. See Index.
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
	return keys, nil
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
	if s, _ := r.Kid.(string); len(s) <= maxLabel {
		k.Label = s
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

// Index maps the key IDs that a signature can use to the keys of one agent.
//
// Draft -01 section 5.2 says that a keyid MUST be a thumbprint, and section 5.5
// that a kid at the well-known path MUST be one too. Google sends and publishes
// short labels instead, so a label also finds its key. A thumbprint always wins
// over a label, and a label that two keys share finds neither. The label only
// selects among the agent's own keys: the signature must still verify.
func Index(keys []Key) map[string]*Key {
	byID := make(map[string]*Key, len(keys))
	for i := range keys {
		byID[keys[i].Thumbprint] = &keys[i]
	}
	labels := map[string]string{} // to a thumbprint, or to nothing if shared
	for _, k := range keys {
		if k.Label == "" || byID[k.Label] != nil {
			continue
		}
		if t, ok := labels[k.Label]; ok && t != k.Thumbprint {
			labels[k.Label] = ""
			continue
		}
		labels[k.Label] = k.Thumbprint
	}
	for label, t := range labels {
		if t != "" {
			byID[label] = byID[t]
		}
	}
	return byID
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

// MarshalJSON encodes k's public members, label and validity times. It fails for an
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
	if k.Label != "" {
		m["kid"] = k.Label
	}
	if k.NotBefore != math.MinInt64 {
		m["nbf"] = k.NotBefore
	}
	if k.NotAfter != math.MaxInt64 {
		m["exp"] = k.NotAfter
	}
	return json.Marshal(m)
}
