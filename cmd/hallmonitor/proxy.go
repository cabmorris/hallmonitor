package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/cabmorris/hallmonitor"
)

type resultKey struct{}

// newProxy returns a reverse proxy that adds the Hallmonitor-* headers and
// otherwise changes as little as it can.
func newProxy(monitor *hallmonitor.Monitor, upstream *url.URL, m *metrics, log *slog.Logger) http.Handler {
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass the client's Accept-Encoding on as it is
	}
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // do not delay streamed responses
		ErrorLog:      slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(upstream)
			p.Out.Host = p.In.Host
			if upstream.RawQuery == "" {
				// ReverseProxy drops query parameters it cannot parse. The
				// upstream should see what the client sent.
				p.Out.URL.RawQuery = p.In.URL.RawQuery
				p.Out.URL.ForceQuery = p.In.URL.ForceQuery
			}
			setForwarded(p)
			// ReverseProxy has already removed headers named in Connection, so
			// a client cannot use that to remove these.
			stripHeaders(p.Out.Header)
			res, _ := p.In.Context().Value(resultKey{}).(hallmonitor.Result)
			setHeaders(p.Out.Header, res)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return // the client left
			}
			m.upstreamErrors.Add(1)
			log.Warn("upstream request failed", slog.String("error", err.Error()))
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := m.identify(monitor, r)
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), resultKey{}, res)))
	})
}

// setForwarded appends the client to X-Forwarded-For. It keeps X-Forwarded-Host
// and X-Forwarded-Proto from a proxy in front, and sets them when absent.
func setForwarded(p *httputil.ProxyRequest) {
	p.Out.Header["X-Forwarded-For"] = p.In.Header["X-Forwarded-For"]
	host, proto := p.In.Header["X-Forwarded-Host"], p.In.Header["X-Forwarded-Proto"]
	p.SetXForwarded()
	if len(host) > 0 {
		p.Out.Header["X-Forwarded-Host"] = host
	}
	if len(proto) > 0 {
		p.Out.Header["X-Forwarded-Proto"] = proto
	}
	if f := p.In.Header["Forwarded"]; len(f) > 0 {
		p.Out.Header["Forwarded"] = f
	}
}
