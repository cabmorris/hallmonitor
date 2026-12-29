package directory

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"net/http"
	"time"

	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/sfv"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
	"github.com/cabmorris/hallmonitor/internal/verify"
)

// directoryTag is the tag of a directory response signature.
const directoryTag = "http-message-signatures-directory"

// prove validates the signatures on a directory response (draft -01 appendix
// B.1). It returns the thumbprints of the keys that signed it, and whether any
// directory signature was present.
//
// A key fetched from its own URL is usable without a proof, and an invalid
// proof does not disable the key: TLS already ties the response to the URL.
func prove(h http.Header, authority string, body []byte, keys []jwk.Key, now time.Time) (proven map[string]bool, signed bool) {
	var inputs, sigs sfv.Parser
	in, err := inputs.Dictionary(h["Signature-Input"])
	if err != nil {
		return nil, false
	}
	values, err := sigs.Dictionary(h["Signature"])
	if err != nil {
		return nil, false
	}
	var builder sigbase.Builder
	var base []byte
	m := sigbase.Message{Header: h, Status: http.StatusOK, Request: &sigbase.Message{Authority: authority}}
	digestOK, digestChecked := false, false
	checked := 0
	for _, sig := range in {
		tag, _ := sig.Params.Get("tag")
		if tag.Kind != sfv.String || tag.Text() != directoryTag {
			continue
		}
		signed = true
		if checked++; checked > jwk.MaxKeys { // one signature per key is enough
			break
		}
		created, _ := sig.Params.Get("created")
		expires, _ := sig.Params.Get("expires")
		keyID, _ := sig.Params.Get("keyid")
		if created.Kind != sfv.Integer || expires.Kind != sfv.Integer || keyID.Kind != sfv.String ||
			created.Int() > now.Unix() || expires.Int() < now.Unix() || !coversDirectory(sig) {
			continue
		}
		key := findKey(keys, keyID.Text())
		value := findMember(values, sig.Key)
		if key == nil || value.Kind != sfv.Bytes {
			continue
		}
		if !digestChecked {
			digestOK, digestChecked = digestMatches(h["Content-Digest"], body), true
		}
		if !digestOK {
			continue
		}
		if base, err = builder.Append(base[:0], &m, sig); err != nil {
			continue
		}
		if verify.Signature(key, base, value.AppendBytes(nil)) {
			if proven == nil {
				proven = map[string]bool{}
			}
			proven[key.Thumbprint] = true
		}
	}
	return proven, signed
}

// coversDirectory reports whether sig covers the request's @authority and the
// response's Content-Digest.
func coversDirectory(sig sfv.Member) bool {
	var auth, digest bool
	for _, c := range sig.Inner {
		switch c.Value.Text() {
		case "@authority":
			req, _ := c.Params.Get("req")
			auth = auth || req.Bool()
		case "content-digest":
			digest = digest || len(c.Params) == 0
		}
	}
	return auth && digest
}

func findKey(keys []jwk.Key, thumbprint string) *jwk.Key {
	for i := range keys {
		if keys[i].Thumbprint == thumbprint {
			return &keys[i]
		}
	}
	return nil
}

func findMember(ms []sfv.Member, key string) sfv.Value {
	for i := range ms {
		if ms[i].Key == key {
			return ms[i].Value
		}
	}
	return sfv.Value{}
}

// digestMatches checks Content-Digest (RFC 9530). Every digest with a known
// algorithm must match, and there must be at least one.
func digestMatches(lines []string, body []byte) bool {
	var p sfv.Parser
	ms, err := p.Dictionary(lines)
	if err != nil {
		return false
	}
	found := false
	for _, m := range ms {
		var sum []byte
		switch m.Key {
		case "sha-256":
			s := sha256.Sum256(body)
			sum = s[:]
		case "sha-512":
			s := sha512.Sum512(body)
			sum = s[:]
		default:
			continue
		}
		if !bytes.Equal(m.Value.AppendBytes(nil), sum) {
			return false
		}
		found = true
	}
	return found
}
