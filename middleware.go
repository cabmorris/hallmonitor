package hallmonitor

import (
	"context"
	"net/http"
)

type contextKey struct{}

// Middleware returns middleware that identifies each request and stores the
// Result in its context. It passes every request through, whatever the Result.
func Middleware(m *Monitor) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), m.Identify(r))))
		})
	}
}

// NewContext returns a copy of ctx that carries res, for FromContext to read.
// Middleware does this already. Use NewContext to call Identify from another
// kind of middleware, or to test a handler with a Result of your choice.
func NewContext(ctx context.Context, res Result) context.Context {
	return context.WithValue(ctx, contextKey{}, res)
}

// FromContext returns the Result that Middleware or NewContext stored in ctx.
// The second value is false if there is none, and the Result is then Unsigned.
func FromContext(ctx context.Context) (Result, bool) {
	r, ok := ctx.Value(contextKey{}).(Result)
	return r, ok
}
