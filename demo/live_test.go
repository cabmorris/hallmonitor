package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor"
)

func startTest(t *testing.T, base, shape string) test {
	t.Helper()
	resp, body := call(t, "POST", base+"/live?shape="+shape)
	var got test
	if err := json.Unmarshal([]byte(body), &got); err != nil || resp.StatusCode != 200 || len(got.Code) != 24 || got.Shape != shape {
		t.Fatalf("got %d %s, %v", resp.StatusCode, body, err)
	}
	return got
}

func readTest(t *testing.T, base, code string) test {
	t.Helper()
	_, body := call(t, "GET", base+"/live/"+code)
	var got test
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestLive(t *testing.T) {
	base, s := startSite(t)
	code := startTest(t, base, "star").Code
	link := base + "/t/" + code

	send := func(method, form string, sign, tamper bool) (int, string) {
		req, _ := http.NewRequest(method, link, strings.NewReader(form))
		if form != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if tamper {
			req.Header.Set(noteHeader, "original")
		}
		if sign {
			s.agent.signRequest(req, time.Now())
		}
		if tamper {
			req.Header.Set(noteHeader, "changed")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for _, tt := range []struct {
		method, form string
		sign, tamper bool
		code         int
		text         string
	}{
		{"GET", "", false, false, 200, "cannot say who you are"},
		{"GET", "", true, false, 200, "Your signature proves it"},
		{"POST", "shape=star", true, false, 200, "You pressed <strong>star</strong>"},
		{"GET", "", true, true, 200, "does not prove it"},
		{"POST", "shape=<b>", true, false, 400, ""},
		{"HEAD", "", true, false, 200, ""},
	} {
		if got, body := send(tt.method, tt.form, tt.sign, tt.tamper); got != tt.code || !strings.Contains(body, tt.text) {
			t.Errorf("%s %q: got %d %s", tt.method, tt.form, got, body)
		}
	}

	got := readTest(t, base, code).Visits
	if len(got) != 4 {
		t.Fatalf("got %d visits: %+v", len(got), got)
	}
	for i, want := range []struct {
		status hallmonitor.Status
		press  string
		signed bool
	}{{hallmonitor.Unsigned, "", false}, {hallmonitor.Verified, "", true}, {hallmonitor.Verified, "star", true}, {hallmonitor.Unverified, "", false}} {
		v := got[i]
		if v.N != i+1 || v.Result.Status != want.status || v.Press != want.press || (v.Signed != nil) != want.signed || time.Since(v.At) > time.Minute {
			t.Errorf("visit %d: got %+v", i+1, v)
		}
	}
	if got[3].Result.Agent != nil || got[3].Result.Claimed == nil {
		t.Error("an unproven agent is not marked as a claim")
	}
	// Another test does not see them.
	if other := startTest(t, base, "moon"); len(readTest(t, base, other.Code).Visits) != 0 {
		t.Error("tests share visits")
	}
	for path, want := range map[string]int{"/live/none": 404, "/t/none": 404} {
		if resp, _ := call(t, "GET", base+path); resp.StatusCode != want {
			t.Errorf("%s: got %d", path, resp.StatusCode)
		}
	}
	if resp, _ := call(t, "POST", base+"/live?shape=other"); resp.StatusCode != 400 {
		t.Errorf("unknown shape: got %d", resp.StatusCode)
	}
}

func TestLiveIsDeletedAndLimited(t *testing.T) {
	l := newLive()
	l.life = 20 * time.Millisecond
	code := l.start("star").Code
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		l.mu.Lock()
		n := len(l.tests)
		l.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the test was not deleted")
		}
	}
	if l.add(code, visit{}) != 0 {
		t.Error("a deleted test took a visit")
	}

	l = newLive()
	first := l.start("star").Code
	for range maxTests {
		code = l.start("star").Code
	}
	if _, ok := l.get(first); ok || len(l.tests) != maxTests {
		t.Errorf("kept %d tests", len(l.tests))
	}
	for range maxVisits + 5 {
		l.add(code, visit{})
	}
	if got, _ := l.get(code); len(got.Visits) != maxVisits || got.Visits[maxVisits-1].N != maxVisits+5 {
		t.Errorf("kept %d visits", len(got.Visits))
	}
}

func TestSignedAt(t *testing.T) {
	for input, want := range map[string]int64{
		`a=("@authority");created=17;expires=18`:                             17,
		`a=("@authority" "x";key="created=9");nonce=";created=1";created=17`: 17,
		`a=("@authority");created=17, b=("@authority");created=19`:           0,
		`a=("@authority");created=17, b=("@authority")`:                      0,
		`a=("@authority")`:                0,
		`a=();created=x`:                  0,
		`a=();created=999999999999999999`: 0,
	} {
		got := signedAt(http.Header{"Signature-Input": {input}})
		if (got == nil) != (want == 0) || (got != nil && got.Unix() != want) {
			t.Errorf("%s: got %v", input, got)
		}
	}
}

func FuzzSignedAt(f *testing.F) {
	f.Add(`a=("@authority");created=17`)
	f.Fuzz(func(t *testing.T, s string) {
		if at := signedAt(http.Header{"Signature-Input": {s}}); at != nil && !strings.Contains(s, "created=") {
			t.Errorf("got %v", at)
		}
	})
}

func TestDemoAgent(t *testing.T) {
	base, s := startSite(t)
	got := startTest(t, base, "leaf")
	if resp, body := call(t, "POST", base+"/live/"+got.Code+"/demo-agent"); resp.StatusCode != 204 {
		t.Fatalf("got %d %s", resp.StatusCode, body)
	}
	v := readTest(t, base, got.Code).Visits
	if len(v) != 4 || v[0].Press != "" || v[1].Press != "leaf" || v[2].Kind != kindScript || v[3].Kind != kindData || v[2].From != 1 || v[3].From != 1 {
		t.Fatalf("got %+v", v)
	}
	for _, x := range v {
		if x.Result.Agent == nil || x.Result.Agent.ID != s.agent.url {
			t.Errorf("got %+v", x)
		}
	}
	if resp, _ := call(t, "POST", base+"/live/none/demo-agent"); resp.StatusCode != 404 {
		t.Errorf("got %d", resp.StatusCode)
	}
}

func TestCollector(t *testing.T) {
	base, s := startSite(t)
	code := startTest(t, base, "star").Code
	resp, body := call(t, "GET", base+"/t/"+code)
	script := s.collector.String() + "/c/" + code + "/1/script.js"
	if !strings.Contains(body, script) || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self' "+s.collector.String()+";") {
		t.Errorf("got %v %s", resp.Header, body)
	}
	if resp, _ := call(t, "GET", script); resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/javascript") {
		t.Errorf("script: got %d", resp.StatusCode)
	}
	if resp, _ := call(t, "POST", s.collector.String()+"/c/"+code+"/1/data"); resp.StatusCode != 204 {
		t.Errorf("data: got %d", resp.StatusCode)
	}
	v := readTest(t, base, code).Visits
	if len(v) != 3 || v[1].Kind != kindScript || v[2].Kind != kindData || v[2].From != 1 || v[2].Result.Status != hallmonitor.Unsigned {
		t.Errorf("got %+v", v)
	}
	for _, u := range []string{base + "/c/" + code + "/1/script.js", s.collector.String() + "/c/none/1/script.js", s.collector.String() + "/c/" + code + "/x/script.js"} {
		if resp, _ := call(t, "GET", u); resp.StatusCode != 404 {
			t.Errorf("%s: got %d", u, resp.StatusCode)
		}
	}
	if resp, _ := call(t, "GET", base+"/"); strings.Contains(resp.Header.Get("Content-Security-Policy"), s.collector.Host) {
		t.Error("the home page allows the other origin")
	}
}

// A forged name is text on the page, never markup.
func TestVisitPageEscapes(t *testing.T) {
	base, _ := startSite(t)
	link := base + "/t/" + startTest(t, base, "star").Code
	req, _ := http.NewRequest("POST", link, strings.NewReader(url.Values{"shape": {`"><script>`}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); strings.Contains(string(body), `"><script>`) {
		t.Errorf("got %s", body)
	}
}
