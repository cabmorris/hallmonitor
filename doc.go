// Package hallmonitor identifies bots and agents from HTTP requests that carry
// Web Bot Auth signatures.
//
// It reports whether a request was signed, whether the signature is verified,
// and which agent sent it. It never decides whether to allow a request.
package hallmonitor
