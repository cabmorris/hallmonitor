package directory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
)

// mediaType is required for directories at the well-known path. Draft -01 sets
// no media type for other URLs (section 5.5.1).
const mediaType = "application/http-message-signatures-directory+json"

// Bounds on how long a directory is cached.
const (
	minTTL = 5 * time.Minute
	maxTTL = 24 * time.Hour
)

// fetched is a successful fetch.
type fetched struct {
	keys    []jwk.Key
	ttl     time.Duration
	noStore bool
	// proven holds the thumbprints of keys with a valid directory signature.
	proven map[string]bool
	signed bool // the response has directory signatures, valid or not
}

// Response is what Fetch read from an agent's directory.
type Response struct {
	Keys []jwk.Key
	// Proven holds the thumbprints of the keys that signed the response (draft
	// -01 appendix B.1).
	Proven map[string]bool
}

// Fetch requests one directory through the SSRF guard, without a cache. The
// registry crawler uses it.
func Fetch(ctx context.Context, u canon.URL) (*Response, error) {
	f := newFetcher(newGuard(), time.Now)
	defer f.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, backgroundTimeout)
	defer cancel()
	got, err := f.fetch(ctx, u)
	if err != nil {
		return nil, err
	}
	return &Response{Keys: got.keys, Proven: got.proven}, nil
}

// fetchError is a failed fetch.
type fetchError struct {
	err        error
	retryAfter time.Duration // from Retry-After; 0 if absent
}

func (e *fetchError) Error() string { return e.err.Error() }
func (e *fetchError) Unwrap() error { return e.err }

// fetcher requests key directories through the SSRF guard.
type fetcher struct {
	client *http.Client
	now    func() time.Time
}

func newFetcher(g *guard, now func() time.Time) *fetcher {
	return &fetcher{now: now, client: &http.Client{
		Transport: g.transport(),
		// Draft -01 section 5.5: redirects must not be followed. The 3xx
		// response then fails the status check.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// get requests an https URL and returns a body of at most maxSize bytes. The
// deadline of ctx bounds the whole exchange, including reading the body.
func (f *fetcher) get(ctx context.Context, rawURL, accept string, maxSize int64) (http.Header, []byte, error) {
	target, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, &fetchError{err: err}
	}
	if !strings.EqualFold(target.Scheme, "https") || target.User != nil {
		return nil, nil, &fetchError{err: errors.New("the URL is not https")}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, nil, &fetchError{err: err}
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "hallmonitor")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, nil, &fetchError{err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, &fetchError{
			err:        fmt.Errorf("status %d", resp.StatusCode),
			retryAfter: retryAfter(resp.Header.Get("Retry-After"), f.now()),
		}
	}
	// No coding was offered, so none should be used. Refusing one means the
	// size limit below is on decoded bytes, with nothing left to expand.
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, nil, &fetchError{err: errors.New("unexpected content encoding")}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, nil, &fetchError{err: err}
	}
	if int64(len(body)) > maxSize {
		return nil, nil, &fetchError{err: errors.New("the response is too large")}
	}
	return resp.Header, body, nil
}

// fetch requests u's key directory.
func (f *fetcher) fetch(ctx context.Context, u canon.URL) (*fetched, error) {
	header, body, err := f.get(ctx, u.Fetch, mediaType+", application/json;q=0.9", jwk.MaxSize)
	if err != nil {
		return nil, err
	}
	if isWellKnown(u.ID) {
		if mt, _, err := mime.ParseMediaType(header.Get("Content-Type")); err != nil || mt != mediaType {
			return nil, &fetchError{err: errors.New("wrong media type for the well-known path")}
		}
	}
	keys, err := jwk.ParseSet(body)
	if err != nil {
		return nil, &fetchError{err: err}
	}
	now := f.now()
	out := &fetched{keys: keys}
	out.ttl, out.noStore = lifetime(header, now)
	out.proven, out.signed = prove(header, authority(u), body, keys, now)
	return out, nil
}

// isWellKnown reports whether the whole path of a normalized URL is the
// well-known path.
func isWellKnown(id string) bool {
	rest := strings.TrimPrefix(id, "https://")
	i := strings.IndexByte(rest, '/')
	return i >= 0 && rest[i:] == canon.WellKnownPath
}

// authority returns the normalized host and port of u.
func authority(u canon.URL) string {
	rest := strings.TrimPrefix(u.ID, "https://")
	host, _, _ := strings.Cut(rest, "/")
	return host
}

// lifetime returns how long to cache a response, from Cache-Control or Expires,
// within [minTTL, maxTTL].
//
// The floor applies to no-store and no-cache too. That departs from RFC 9111 on
// purpose (PLAN.md section 6): honoring them would mean a fetch per request.
// noStore keeps the directory out of the cache file.
func lifetime(h http.Header, now time.Time) (ttl time.Duration, noStore bool) {
	maxAge, noCache := int64(-1), false
	for _, line := range h.Values("Cache-Control") {
		for line != "" {
			var name, value string
			name, value, line = nextDirective(line)
			switch strings.ToLower(name) {
			case "no-store":
				noStore = true
			case "no-cache":
				noCache = true
			case "max-age":
				n := parseSeconds(value) // an invalid value counts as stale
				if maxAge < 0 || n < maxAge {
					maxAge = n
				}
			}
		}
	}
	switch {
	case noStore || noCache:
	case maxAge >= 0:
		ttl = time.Duration(maxAge-min(maxAge, parseSeconds(h.Get("Age")))) * time.Second
	default:
		if expires, err := http.ParseTime(h.Get("Expires")); err == nil {
			date, err := http.ParseTime(h.Get("Date"))
			if err != nil {
				date = now
			}
			ttl = expires.Sub(date)
		}
	}
	return min(max(ttl, minTTL), maxTTL), noStore
}

// nextDirective splits the first directive from a Cache-Control value. A quoted
// value can contain commas.
func nextDirective(s string) (name, value, rest string) {
	i := strings.IndexAny(s, ",=")
	if i < 0 {
		return strings.TrimSpace(s), "", ""
	}
	name = strings.TrimSpace(s[:i])
	if s[i] == ',' {
		return name, "", s[i+1:]
	}
	s = strings.TrimLeft(s[i+1:], " \t")
	if strings.HasPrefix(s, `"`) {
		s = s[1:]
		end := 0
		for end < len(s) && s[end] != '"' {
			if s[end] == '\\' && end+1 < len(s) {
				end++
			}
			end++
		}
		value, s = s[:end], s[min(end+1, len(s)):]
		_, rest, _ = strings.Cut(s, ",")
		return name, value, rest
	}
	value, rest, _ = strings.Cut(s, ",")
	return name, strings.TrimSpace(value), rest
}

// parseSeconds parses a non-negative count of seconds. It caps large values at
// a year, so that conversions cannot overflow, and returns 0 for invalid ones.
func parseSeconds(s string) int64 {
	const year = 365 * 24 * 60 * 60
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if errors.Is(err, strconv.ErrRange) {
		return year
	}
	if err != nil {
		return 0
	}
	return int64(min(n, year))
}

func retryAfter(s string, now time.Time) time.Duration {
	if t, err := http.ParseTime(s); err == nil {
		return max(t.Sub(now), 0)
	}
	return time.Duration(parseSeconds(s)) * time.Second
}
