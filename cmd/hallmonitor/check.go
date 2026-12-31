package main

import (
	"crypto/tls"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/cabmorris/hallmonitor"
)

// checker answers a proxy's question about a request. It always replies 200,
// with the result in headers, so the proxy never blocks the request.
type checker struct {
	monitor  *hallmonitor.Monitor
	metrics  *metrics
	log      *slog.Logger
	original func(*http.Request) (*http.Request, bool)
	warn     sync.Once
}

func (c *checker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	orig, ok := c.original(r)
	if !ok {
		// A wrong proxy configuration must not take the site down. Signed
		// requests fail to verify, and this message says why.
		c.warn.Do(func() {
			c.log.Error("the proxy does not send the original request's method, host and URI; check its configuration")
		})
	}
	setHeaders(w.Header(), c.metrics.identify(c.monitor, orig))
	w.WriteHeader(http.StatusOK)
}

// Headers that the nginx configuration sets on the subrequest.
const (
	originalMethod = "X-Original-Method"
	originalHost   = "X-Original-Host"
	originalURI    = "X-Original-Uri"
	originalProto  = "X-Original-Proto"
	originalLength = "X-Original-Content-Length"
	originalAddr   = "X-Original-Addr"
)

// fromNginx rebuilds the request that nginx is asking about. auth_request sends
// the client's headers, with its own method, URI and host.
func fromNginx(r *http.Request) (*http.Request, bool) {
	o := rebuilt(r)
	method, host, uri := r.Header.Get(originalMethod), r.Header.Get(originalHost), r.Header.Get(originalURI)
	o.Method, o.Host, o.RequestURI = method, host, uri
	setScheme(o, r.Header.Get(originalProto))
	// Without this header the address is unknown. The connection is nginx's own.
	o.RemoteAddr = r.Header.Get(originalAddr)
	// nginx drops the body and has to drop its length too.
	if n := r.Header.Get(originalLength); n != "" {
		o.Header.Set("Content-Length", n)
	}
	for _, name := range []string{originalMethod, originalHost, originalURI, originalProto, originalLength, originalAddr} {
		o.Header.Del(name)
	}
	return o, method != "" && host != "" && uri != ""
}

// fromEnvoy rebuilds the request that Envoy is asking about. ext_authz keeps
// the method, host and URI, and Envoy sets X-Forwarded-Proto. Envoy sends the
// original Content-Length only if its configuration copies it.
func fromEnvoy(r *http.Request) (*http.Request, bool) {
	o := rebuilt(r)
	o.RemoteAddr = r.RemoteAddr // Envoy appends the client to X-Forwarded-For
	setScheme(o, r.Header.Get("X-Forwarded-Proto"))
	o.Header.Del("Content-Length") // describes the check, not the request
	if n := r.Header.Get(originalLength); n != "" {
		o.Header.Set("Content-Length", n)
		o.Header.Del(originalLength)
	}
	return o, true
}

// rebuilt copies what a signature can cover. The caller sets the address.
func rebuilt(r *http.Request) *http.Request {
	o := (&http.Request{
		Method:     r.Method,
		Host:       r.Host,
		RequestURI: r.RequestURI,
		Header:     r.Header.Clone(),
	}).WithContext(r.Context())
	return o
}

// setScheme records the scheme that the proxy received.
func setScheme(r *http.Request, proto string) {
	if strings.EqualFold(proto, "https") {
		r.TLS = &tls.ConnectionState{}
	}
}
