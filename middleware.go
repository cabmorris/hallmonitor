package hallmonitor

import (
	"context"
	"net/http"
)

type contextKey struct{}

// Middleware returns middleware that identifies each request and stores the
// Result in its context. It passes every request through, whatever the Result.
func Middleware(i *Identifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), contextKey{}, i.Identify(r))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// FromContext returns the Result that Middleware stored in ctx. The second
// value is false if the request did not pass through Middleware.
func FromContext(ctx context.Context) (Result, bool) {
	r, ok := ctx.Value(contextKey{}).(Result)
	return r, ok
}
