// Command hallmonitor-sign signs HTTP requests with Web Bot Auth. It is a test
// client for verifiers, not a signer for production agents.
//
// Usage:
//
//	hallmonitor-sign keygen [-alg name] -out key.pem
//	hallmonitor-sign directory -key key.pem
//	hallmonitor-sign sign -key key.pem -agent URL [flags] URL
//	hallmonitor-sign send -key key.pem -agent URL [flags] URL
//
// keygen writes a new private key. directory prints the matching key directory,
// to be served at the agent URL. sign prints the signed headers in the form
// that curl reads with -H @-. send makes the request and prints the response.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const usage = `usage:
  hallmonitor-sign keygen [-alg name] -out key.pem
  hallmonitor-sign directory -key key.pem
  hallmonitor-sign sign -key key.pem -agent URL [flags] URL
  hallmonitor-sign send -key key.pem -agent URL [flags] URL

Run a command with -h to list its flags.
`

// maxBody is the most response body that send prints.
const maxBody = 1 << 20

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "hallmonitor-sign:", err)
		}
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "keygen":
		return runKeygen(fs, args[1:], stdout)
	case "directory":
		return runDirectory(fs, args[1:], stdout)
	case "sign", "send":
		return runRequest(ctx, fs, args[1:], stdout, args[0] == "send")
	}
	fmt.Fprint(stderr, usage)
	return fmt.Errorf("unknown command %q", args[0])
}

func runKeygen(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	alg := fs.String("alg", algEd25519, "algorithm: "+strings.Join(algorithms, ", "))
	out := fs.String("out", "", "file to create for the private key (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() > 0 {
		return errors.New("keygen needs -out and takes no arguments")
	}
	k, err := generateKey(*alg)
	if err != nil {
		return err
	}
	data, err := k.marshalPEM()
	if err != nil {
		return err
	}
	// O_EXCL keeps an existing key from being overwritten.
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, k.id)
	return err
}

func runDirectory(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	path := fs.String("key", "", "private key file, PKCS #8 in PEM (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || fs.NArg() > 0 {
		return errors.New("directory needs -key and takes no arguments")
	}
	k, err := loadKey(*path)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "{\"keys\":[%s]}\n", k.jwk)
	return err
}

func runRequest(ctx context.Context, fs *flag.FlagSet, args []string, stdout io.Writer, send bool) error {
	var o options
	path := fs.String("key", "", "private key file, PKCS #8 in PEM (required)")
	fs.StringVar(&o.agent, "agent", "", "agent URL to put in Signature-Agent (required)")
	fs.StringVar(&o.label, "label", "sig1", "signature label")
	fs.BoolVar(&o.legacy, "legacy", false, "send Signature-Agent as a bare string")
	fs.DurationVar(&o.validity, "validity", 5*time.Minute, "time from created to expires")
	method := fs.String("method", http.MethodGet, "request method")
	header := http.Header{}
	fs.Func("H", "request header as \"Name: value\" (repeatable)", func(s string) error {
		name, value, ok := strings.Cut(s, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return errors.New(`want "Name: value"`)
		}
		header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		return nil
	})
	fs.Func("cover", "extra component to sign, such as @method, content-type\nor '\"@query-param\";name=\"q\"' (repeatable)", func(s string) error {
		o.cover = append(o.cover, s)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || o.agent == "" || fs.NArg() != 1 {
		return errors.New("need -key, -agent and one URL")
	}
	k, err := loadKey(*path)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, *method, fs.Arg(0), nil)
	if err != nil {
		return err
	}
	if s := req.URL.Scheme; (s != "http" && s != "https") || req.URL.Host == "" {
		return errors.New("the request URL must be an absolute http or https URL")
	}
	req.Header = header
	if host := header.Get("Host"); host != "" {
		req.Host = host
		header.Del("Host")
	}
	o.created = time.Now()
	if err := sign(req, k, o); err != nil {
		return err
	}
	if !send {
		return printHeaders(stdout, req)
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		// The signature covers this URL's authority, so it would not hold for
		// a redirect to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	fmt.Fprintln(stdout, resp.Proto, resp.Status)
	if err := resp.Header.Write(stdout); err != nil {
		return err
	}
	fmt.Fprintln(stdout)
	_, err = io.Copy(stdout, io.LimitReader(resp.Body, maxBody))
	return err
}

func printHeaders(w io.Writer, req *http.Request) error {
	if req.Host != "" && req.Host != req.URL.Host {
		if _, err := fmt.Fprintf(w, "Host: %s\n", req.Host); err != nil {
			return err
		}
	}
	var b strings.Builder
	if err := req.Header.Write(&b); err != nil {
		return err
	}
	_, err := io.WriteString(w, strings.ReplaceAll(b.String(), "\r\n", "\n"))
	return err
}
