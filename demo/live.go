package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cabmorris/hallmonitor"
)

// A live test lets a visitor watch an agent use this site. The visitor picks a
// shape and gives an agent the test's link. Each request to the link is
// identified, and the visitor's page shows it.
//
// A test is held in memory only and deleted after liveFor. It has no address or
// browser details of anyone.
const (
	liveFor   = 10 * time.Minute
	maxTests  = 300
	maxVisits = 20 // the latest ones in each test
)

var shapes = []string{"star", "moon", "heart", "bolt", "drop", "leaf"}

type visit struct {
	N      int                `json:"n"` // counts from 1
	At     time.Time          `json:"at"`
	Signed *time.Time         `json:"signed,omitempty"` // only when verified
	Press  string             `json:"press,omitempty"`  // the shape, if this was a press
	Result hallmonitor.Result `json:"result"`
}

type test struct {
	Code    string    `json:"code"`
	Shape   string    `json:"shape"`
	Expires time.Time `json:"expires"`
	Visits  []visit   `json:"visits"`
	count   int
}

type live struct {
	mu    sync.Mutex
	tests map[string]*test
	life  time.Duration
}

func newLive() *live { return &live{tests: map[string]*test{}, life: liveFor} }

// start creates a test. When there are too many, the oldest one ends early.
func (l *live) start(shape string) test {
	b := make([]byte, 12)
	rand.Read(b)
	t := &test{Code: hex.EncodeToString(b), Shape: shape, Expires: time.Now().Add(l.life), Visits: []visit{}}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.tests) >= maxTests {
		var oldest *test
		for _, o := range l.tests {
			if oldest == nil || o.Expires.Before(oldest.Expires) {
				oldest = o
			}
		}
		delete(l.tests, oldest.Code)
	}
	l.tests[t.Code] = t
	time.AfterFunc(l.life, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.tests, t.Code)
	})
	return *t
}

func (l *live) get(code string) (test, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.tests[code]
	if !ok {
		return test{}, false
	}
	out := *t
	out.Visits = slices.Clone(t.Visits)
	return out, true
}

func (l *live) add(code string, v visit) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.tests[code]
	if !ok {
		return false
	}
	t.count++
	v.N = t.count
	if len(t.Visits) >= maxVisits {
		t.Visits = slices.Delete(t.Visits, 0, 1)
	}
	t.Visits = append(t.Visits, v)
	return true
}

var (
	quoted  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	created = regexp.MustCompile(`;\s*created=(\d{1,11})(?:$|[;,\s])`)
)

// signedAt reads when a request was signed. Call it only for a verified request.
// It returns nil unless there is one signature, because the library does not say
// which one it verified.
func signedAt(h http.Header) *time.Time {
	input := quoted.ReplaceAllString(strings.Join(h.Values("Signature-Input"), ","), "")
	m := created.FindAllStringSubmatch(input, 2)
	if len(m) != 1 || strings.Count(input, "(") != 1 {
		return nil
	}
	sec, err := strconv.ParseInt(m[0][1], 10, 64)
	if err != nil {
		return nil
	}
	t := time.Unix(sec, 0).UTC()
	return &t
}

func (s *site) startTest(w http.ResponseWriter, r *http.Request) {
	shape := r.URL.Query().Get("shape")
	if !slices.Contains(shapes, shape) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Pick one of the shapes."})
		return
	}
	writeJSON(w, http.StatusOK, s.live.start(shape))
}

func (s *site) readTest(w http.ResponseWriter, r *http.Request) {
	t, ok := s.live.get(r.PathValue("code"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "This test has ended."})
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// sendDemoAgent makes the demo agent open a test's link and press its shape, over
// the network, as any other agent would.
func (s *site) sendDemoAgent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.live.get(r.PathValue("code"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "This test has ended."})
		return
	}
	link := s.base.String() + "/t/" + t.Code
	err := s.sendSigned(r.Context(), http.MethodGet, link, "")
	if err == nil {
		select { // so that a visitor sees both steps
		case <-time.After(1500 * time.Millisecond):
			err = s.sendSigned(r.Context(), http.MethodPost, link, "shape="+t.Shape)
		case <-r.Context().Done():
			return
		}
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "The demo could not reach itself. Try again."})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *site) sendSigned(ctx context.Context, method, link, form string) error {
	req, err := http.NewRequestWithContext(ctx, method, link, strings.NewReader(form))
	if err != nil {
		return err
	}
	if form != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	s.agent.signRequest(req, time.Now())
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// visitTest is the page an agent opens. GET is a visit and POST presses a shape.
// It answers everyone, signed or not.
func (s *site) visitTest(w http.ResponseWriter, r *http.Request) {
	res := s.monitor.Identify(r)
	v := visit{At: time.Now().UTC(), Result: res}
	if res.Status == hallmonitor.Verified {
		v.Signed = signedAt(r.Header)
	}
	var err error
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		if v.Press = r.PostFormValue("shape"); !slices.Contains(shapes, v.Press) {
			v.Press, err = "", errors.New("no such shape")
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex")
	code := r.PathValue("code")
	found := false
	switch {
	case err != nil:
		w.WriteHeader(http.StatusBadRequest)
	case r.Method == http.MethodHead: // not a visit
		_, found = s.live.get(code)
	default:
		found = s.live.add(code, v)
	}
	if err == nil && !found {
		w.WriteHeader(http.StatusNotFound)
	}
	s.visitPage.Execute(w, map[string]any{
		"Found": found, "Code": code, "Shapes": shapes, "Press": v.Press,
		"Status": res.Status.String(), "Agent": res.Agent, "Claimed": res.Claimed, "Reason": res.Reason,
	})
}
