package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/sfv"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
	"github.com/cabmorris/hallmonitor/internal/verify"
)

const (
	algEd25519 = "ed25519"
	algRSA     = "rsa-pss-sha512"
	algP256    = "ecdsa-p256-sha256"
)

var algorithms = []string{algEd25519, algRSA, algP256}

// key is a private key with its public JWK.
type key struct {
	private crypto.Signer
	alg     string
	jwk     string
	id      string // thumbprint
}

func generateKey(alg string) (*key, error) {
	var private crypto.Signer
	var err error
	switch alg {
	case algEd25519:
		_, private, err = ed25519.GenerateKey(rand.Reader)
	case algRSA:
		private, err = rsa.GenerateKey(rand.Reader, 2048)
	case algP256:
		private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, fmt.Errorf("unknown algorithm %q: want %s", alg, strings.Join(algorithms, ", "))
	}
	if err != nil {
		return nil, err
	}
	return newKey(private)
}

func loadKey(path string) (*key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: want a PKCS #8 \"PRIVATE KEY\" PEM block", path)
	}
	private, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: key cannot sign", path)
	}
	k, err := newKey(signer)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

func newKey(private crypto.Signer) (*key, error) {
	b64 := base64.RawURLEncoding.EncodeToString
	k := &key{private: private}
	switch pub := private.Public().(type) {
	case ed25519.PublicKey:
		k.alg = algEd25519
		k.jwk = fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":"%s"`, b64(pub))
	case *rsa.PublicKey:
		k.alg = algRSA
		k.jwk = fmt.Sprintf(`{"kty":"RSA","n":"%s","e":"%s"`, b64(pub.N.Bytes()), b64(big.NewInt(int64(pub.E)).Bytes()))
	case *ecdsa.PublicKey:
		p, err := pub.Bytes()
		if err != nil {
			return nil, err
		}
		if pub.Curve != elliptic.P256() {
			return nil, errors.New("the only supported curve is P-256")
		}
		k.alg = algP256
		k.jwk = fmt.Sprintf(`{"kty":"EC","crv":"P-256","x":"%s","y":"%s"`, b64(p[1:33]), b64(p[33:]))
	default:
		return nil, errors.New("unsupported key type")
	}
	keys, err := jwk.ParseSet([]byte(`{"keys":[` + k.jwk + `}]}`))
	if err != nil {
		return nil, err
	}
	if len(keys) != 1 || keys[0].Type == jwk.Unsupported {
		return nil, fmt.Errorf("unsupported key: RSA keys must have %d to %d bits", jwk.MinRSABits, jwk.MaxRSABits)
	}
	k.id = keys[0].Thumbprint
	k.jwk += fmt.Sprintf(`,"kid":"%s","use":"sig"}`, k.id)
	return k, nil
}

func (k *key) marshalPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.private)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func (k *key) sign(base []byte) ([]byte, error) {
	switch p := k.private.(type) {
	case *rsa.PrivateKey:
		sum := sha512.Sum512(base)
		return rsa.SignPSS(rand.Reader, p, crypto.SHA512, sum[:], &rsa.PSSOptions{SaltLength: sha512.Size})
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(base)
		r, s, err := ecdsa.Sign(rand.Reader, p, sum[:])
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig, nil
	}
	return k.private.Sign(rand.Reader, base, crypto.Hash(0))
}

// options describe one signature.
type options struct {
	agent    string
	label    string
	legacy   bool
	cover    []string // beyond @authority and signature-agent
	created  time.Time
	validity time.Duration
}

// sign adds Signature-Agent, Signature-Input and Signature to req.
func sign(req *http.Request, k *key, o options) error {
	parse := canon.Dictionary
	if o.legacy {
		parse = canon.Legacy
	}
	if _, err := parse(o.agent); err != nil {
		return errors.New("the agent URL must be an absolute https URL without a user or fragment")
	}
	if o.validity < time.Second {
		return errors.New("the validity must be at least 1s")
	}
	for _, name := range []string{"Signature-Agent", "Signature-Input", "Signature"} {
		if len(req.Header.Values(name)) > 0 {
			return fmt.Errorf("%s is set by this command", name)
		}
	}

	// canon accepts no quotes or backslashes, so the URL needs no escaping.
	agentField, agentComponent := `"`+o.agent+`"`, `"signature-agent"`
	if !o.legacy {
		agentField = o.label + "=" + agentField
		agentComponent += `;key="` + o.label + `"`
	}
	components := []string{`"@authority"`, agentComponent}
	for _, c := range o.cover {
		if !strings.HasPrefix(c, `"`) {
			c = `"` + c + `"`
		}
		components = append(components, c)
	}
	nonce := make([]byte, 64)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	input := fmt.Sprintf(`%s=(%s);created=%d;expires=%d;keyid="%s";alg="%s";nonce="%s";tag="%s"`,
		o.label, strings.Join(components, " "), o.created.Unix(), o.created.Add(o.validity).Unix(),
		k.id, k.alg, base64.StdEncoding.EncodeToString(nonce), verify.Tag)

	var p sfv.Parser
	members, err := p.Dictionary([]string{input})
	if err != nil || len(members) != 1 || !members[0].IsInner || members[0].Key != o.label {
		return errors.New("invalid label or covered component")
	}
	req.Header.Set("Signature-Agent", agentField)

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	m := sigbase.FromRequest(req, req.URL.Scheme, sigbase.NormalizeAuthority(host, req.URL.Scheme))
	m.Host = host
	var b sigbase.Builder
	base, err := b.Append(nil, &m, members[0])
	if err != nil {
		return err
	}
	sig, err := k.sign(base)
	if err != nil {
		return err
	}
	req.Header.Set("Signature-Input", o.label+"="+string(sfv.AppendMember(nil, members[0])))
	req.Header.Set("Signature", o.label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return nil
}
