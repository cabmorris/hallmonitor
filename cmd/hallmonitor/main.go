// Command hallmonitor is a sidecar that identifies the sender of each request
// and reports it in Hallmonitor-* headers.
//
// It runs in one of three modes:
//
//	proxy  a reverse proxy in front of one upstream
//	nginx  a target for nginx's auth_request
//	envoy  a target for Envoy's ext_authz filter, over HTTP
//
// It never rejects a request because of a signature. Every flag can also be set
// by an environment variable: -trust-forwarded-host is
// HALLMONITOR_TRUST_FORWARDED_HOST. A flag wins over its variable.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cabmorris/hallmonitor"
	"github.com/cabmorris/hallmonitor/internal/bridge"
)

const (
	modeProxy = "proxy"
	modeNginx = "nginx"
	modeEnvoy = "envoy"
)

// shutdownTimeout bounds the wait for requests in progress.
const shutdownTimeout = 10 * time.Second

type settings struct {
	mode        string
	listen      string
	adminListen string
	upstream    *url.URL
	logLevel    slog.Level
	options     []hallmonitor.Option
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.LookupEnv, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "hallmonitor:", err)
		}
		os.Exit(2)
	}
}

// parse reads flags and HALLMONITOR_* variables.
func parse(args []string, lookupEnv func(string) (string, bool), stderr io.Writer) (*settings, error) {
	s := &settings{}
	fs := flag.NewFlagSet("hallmonitor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&s.mode, "mode", modeProxy, "proxy, nginx or envoy")
	fs.StringVar(&s.listen, "listen", ":8080", "address for requests")
	fs.StringVar(&s.adminListen, "admin-listen", ":9090", "address for /healthz, /readyz and /metrics")
	upstream := fs.String("upstream", "", "upstream URL (required in proxy mode)")
	hostnames := fs.String("hostnames", "", "comma-separated hosts that you serve, or * for any (required)")
	trustHost := fs.Bool("trust-forwarded-host", false, "read the request's host from X-Forwarded-Host (proxy mode)")
	addresses := fs.Bool("published-addresses", false, "also prove an agent by the addresses that its operator publishes")
	proxies := fs.String("trusted-proxies", "", "comma-separated addresses or prefixes of the proxies in front, whose X-Forwarded-For is used")
	registryOnly := fs.Bool("registry-only", false, "verify only agents in the registry")
	registryUpdates := fs.Bool("registry-updates", true, "download new versions of the registry about once a day")
	maxValidity := fs.Duration("max-validity", 24*time.Hour, "longest accepted signature lifetime")
	fetchTimeout := fs.Duration("fetch-timeout", time.Second, "longest wait for keys that are not cached")
	cacheFile := fs.String("cache-file", "", "file that keeps the key cache between runs")
	staticKeys := fs.String("static-keys", "", "comma-separated agentURL=file pairs of key sets that are never fetched")
	fs.TextVar(&s.logLevel, "log-level", slog.LevelInfo, "debug, info, warn or error")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var errs []error
	fs.VisitAll(func(f *flag.Flag) {
		name := "HALLMONITOR_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v, ok := lookupEnv(name); ok && v != "" && !set[f.Name] {
			if err := fs.Set(f.Name, v); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
			}
		}
	})
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	switch s.mode {
	case modeProxy:
		u, err := url.Parse(*upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New("proxy mode needs -upstream with an http or https URL")
		}
		s.upstream = u
	case modeNginx, modeEnvoy:
		if *upstream != "" || *trustHost {
			return nil, fmt.Errorf("-upstream and -trust-forwarded-host do not apply to %s mode", s.mode)
		}
	default:
		return nil, fmt.Errorf("unknown mode %q", s.mode)
	}

	s.options = []hallmonitor.Option{
		hallmonitor.WithMaxValidity(*maxValidity),
		hallmonitor.WithFetchTimeout(*fetchTimeout),
		hallmonitor.WithCacheFile(*cacheFile),
	}
	switch names := splitList(*hostnames); {
	case len(names) == 0:
		return nil, errors.New("-hostnames is required: list the hosts that you serve, or use * for any")
	case len(names) == 1 && names[0] == "*":
		s.options = append(s.options, hallmonitor.WithAnyHostname())
	default:
		s.options = append(s.options, hallmonitor.WithHostnames(names...))
	}
	if *trustHost {
		s.options = append(s.options, hallmonitor.WithTrustForwardedHost())
	}
	if *addresses {
		s.options = append(s.options, hallmonitor.WithPublishedAddresses())
	}
	if list := splitList(*proxies); len(list) > 0 {
		s.options = append(s.options, hallmonitor.WithTrustedProxies(list...))
	}
	if *registryOnly {
		s.options = append(s.options, hallmonitor.WithRegistryOnly())
	}
	if !*registryUpdates {
		s.options = append(s.options, hallmonitor.WithoutRegistryUpdates())
	}
	for _, pair := range splitList(*staticKeys) {
		// A URL can contain "=" in its query, and a file name rarely does.
		i := strings.LastIndexByte(pair, '=')
		if i < 0 {
			return nil, fmt.Errorf("static keys %q: want agentURL=file", pair)
		}
		data, err := os.ReadFile(pair[i+1:])
		if err != nil {
			return nil, err
		}
		s.options = append(s.options, hallmonitor.WithStaticKeys(pair[:i], data))
	}
	return s, nil
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func run(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stderr io.Writer) error {
	s, err := parse(args, lookupEnv, stderr)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: s.logLevel}))
	monitor, err := hallmonitor.New(append(s.options, hallmonitor.WithLogger(log))...)
	if err != nil {
		return err
	}
	defer monitor.Close()

	m := newMetrics()
	var handler http.Handler
	switch s.mode {
	case modeProxy:
		handler = newProxy(monitor, s.upstream, m, log)
	case modeNginx:
		handler = &checker{monitor: monitor, metrics: m, log: log, original: fromNginx}
	case modeEnvoy:
		handler = &checker{monitor: monitor, metrics: m, log: log, original: fromEnvoy}
	}

	main, err := net.Listen("tcp", s.listen)
	if err != nil {
		return err
	}
	admin, err := net.Listen("tcp", s.adminListen)
	if err != nil {
		main.Close()
		return err
	}
	log.Info("listening", slog.String("mode", s.mode), slog.String("address", main.Addr().String()), slog.String("admin", admin.Addr().String()))
	return serve(ctx, log, map[net.Listener]http.Handler{main: handler, admin: adminHandler(bridge.Ready(monitor), m)})
}

// serve runs a server per listener until ctx ends or one fails.
func serve(ctx context.Context, log *slog.Logger, handlers map[net.Listener]http.Handler) error {
	failed := make(chan error, len(handlers))
	var servers []*http.Server
	for l, h := range handlers {
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		}
		servers = append(servers, srv)
		go func() { failed <- srv.Serve(l) }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	stop, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, srv := range servers {
		if e := srv.Shutdown(stop); e != nil {
			srv.Close()
		}
	}
	return err
}

func adminHandler(ready <-chan struct{}, m *metrics) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-ready:
			io.WriteString(w, "ready\n")
		default:
			http.Error(w, "loading the registry's keys", http.StatusServiceUnavailable)
		}
	})
	mux.HandleFunc("GET /metrics", m.serve)
	return mux
}
