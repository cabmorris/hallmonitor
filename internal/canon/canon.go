// Package canon turns Signature-Agent values into canonical agent URLs.
//
// The agent URL rules are in PLAN.md section 7. They follow
// draft-ietf-webbotauth-httpsig-protocol-01 sections 5.2.1 and 5.5.
package canon

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// WellKnownPath is the directory path registered in section 8.1 of the draft.
const WellKnownPath = "/.well-known/http-message-signatures-directory"

// MaxLength is the longest accepted agent URL in bytes.
const MaxLength = 2048

// ErrInvalid reports a value that is not an acceptable agent URL.
var ErrInvalid = errors.New("canon: invalid agent URL")

// URL is an agent URL in the three forms the verifier needs.
type URL struct {
	// Fetch is the URL to request. It is the value as sent, except that a URL
	// without a path has the well-known path added.
	Fetch string
	// Key is the normalized URL with its query. It is the cache key.
	Key string
	// ID is the normalized URL without its query. It identifies the agent.
	ID string
}

// Parse canonicalizes a Signature-Agent value, in the dictionary form or the
// legacy one. It accepts an absolute https URL per RFC 3986. It rejects user
// information and fragments. The first can disguise the host, and the second is
// not part of an absolute URI (RFC 3986 section 4.3).
//
// A URL without a path means the well-known directory on that host. Draft -01
// section 5.5 says to fetch the value as sent, so this departs from it (PLAN.md
// section 7). Agents send bare origins and publish their keys at the well-known
// path, as the draft's own example in section 5.2.5 suggests. A path of "/" is
// a path, and is fetched as sent.
func Parse(raw string) (URL, error) {
	const scheme = "https://"
	if len(raw) > MaxLength || len(raw) < len(scheme) || !strings.EqualFold(raw[:len(scheme)], scheme) {
		return URL{}, ErrInvalid
	}
	rest := raw[len(scheme):]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	path, query := tail, ""
	if i := strings.IndexByte(tail, '?'); i >= 0 {
		path, query = tail[:i], tail[i:]
	}

	fetch := raw
	if path == "" {
		path = WellKnownPath
		fetch = raw[:len(scheme)+end] + path + query
	}

	b := make([]byte, 0, len(fetch)+1)
	b = append(b, scheme...)
	b, ok := appendAuthority(b, authority)
	if !ok {
		return URL{}, ErrInvalid
	}
	pathStart := len(b)
	if b, ok = appendNormalized(b, path, "/:@"); !ok {
		return URL{}, ErrInvalid
	}
	b = removeDotSegments(b, pathStart)
	if len(b) == pathStart {
		b = append(b, '/')
	}
	idLen := len(b)
	if query != "" {
		b = append(b, '?')
		if b, ok = appendNormalized(b, query[1:], "/:@?"); !ok {
			return URL{}, ErrInvalid
		}
	}
	key := string(b)
	return URL{Fetch: fetch, Key: key, ID: key[:idLen]}, nil
}

func appendAuthority(dst []byte, s string) ([]byte, bool) {
	host, port := s, ""
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 {
			return dst, false
		}
		host, port = s[:i+1], s[i+1:]
		addr, err := netip.ParseAddr(host[1:i])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return dst, false
		}
		dst = append(dst, '[')
		dst = addr.AppendTo(dst)
		dst = append(dst, ']')
	} else {
		if i := strings.IndexByte(s, ':'); i >= 0 {
			host, port = s[:i], s[i:]
		}
		if host == "" || len(host) > 254 {
			return dst, false
		}
		for i := range len(host) {
			c := host[i]
			if c >= 'A' && c <= 'Z' {
				c |= 0x20
			}
			if !isAlphaNum(c) && c != '-' && c != '.' && c != '_' {
				return dst, false
			}
			dst = append(dst, c)
		}
	}
	if port == "" || port == ":" {
		return dst, true
	}
	if port[0] != ':' {
		return dst, false
	}
	for i := 1; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return dst, false
		}
	}
	n, err := strconv.ParseUint(port[1:], 10, 16)
	if err != nil || n == 0 {
		return dst, false
	}
	if n != 443 {
		dst = strconv.AppendUint(append(dst, ':'), n, 10)
	}
	return dst, true
}

// appendNormalized appends s with percent-encoding normalized per RFC 3986
// sections 6.2.2.1 and 6.2.2.2. It fails on characters that are not unreserved,
// sub-delims, percent-encoded or in extra.
func appendNormalized(dst []byte, s, extra string) ([]byte, bool) {
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			if !isUnreserved(c) && strings.IndexByte("!$&'()*+,;=", c) < 0 && strings.IndexByte(extra, c) < 0 {
				return dst, false
			}
			dst = append(dst, c)
			continue
		}
		if i+2 >= len(s) {
			return dst, false
		}
		hi, lo := unhex(s[i+1]), unhex(s[i+2])
		if hi > 15 || lo > 15 {
			return dst, false
		}
		i += 2
		if c = hi<<4 | lo; isUnreserved(c) {
			dst = append(dst, c)
		} else {
			dst = append(dst, '%', hex[hi], hex[lo])
		}
	}
	return dst, true
}

// removeDotSegments applies RFC 3986 section 5.2.4 to the path in b[start:].
// The path is empty or starts with "/".
func removeDotSegments(b []byte, start int) []byte {
	out := start // the path is rewritten in place; out never passes the read index
	for i := start; i < len(b); {
		end := i + 1
		for end < len(b) && b[end] != '/' {
			end++
		}
		last := end == len(b)
		switch string(b[i:end]) {
		case "/.":
			if last {
				b[out] = '/'
				out++
			}
		case "/..":
			for out > start {
				out--
				if b[out] == '/' {
					break
				}
			}
			if last {
				b[out] = '/'
				out++
			}
		default:
			out += copy(b[out:], b[i:end])
		}
		i = end
	}
	return b[:out]
}

func isAlphaNum(c byte) bool {
	return (c >= '0' && c <= '9') || (c|0x20 >= 'a' && c|0x20 <= 'z')
}

func isUnreserved(c byte) bool {
	return isAlphaNum(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

// unhex returns the value of a hex digit, or 255 if c is not one.
func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c|0x20 >= 'a' && c|0x20 <= 'f':
		return c | 0x20 - 'a' + 10
	}
	return 255
}

// IsSAIL reports whether a URL is a SAIL file. They have one fixed path
// (draft-kelley-webbotauth-sail-00 section 3), so the path is enough to tell.
func IsSAIL(url string) bool {
	rest, ok := strings.CutPrefix(url, "https://")
	i := strings.IndexByte(rest, '/')
	return ok && i > 0 && rest[i:] == "/.well-known/sail"
}
