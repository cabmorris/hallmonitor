package hallmonitor_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/cabmorris/hallmonitor"
)

func Example() {
	monitor, err := hallmonitor.New(hallmonitor.WithHostnames("example.com"))
	if err != nil {
		log.Fatal(err)
	}
	defer monitor.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := hallmonitor.FromContext(r.Context())
		switch res.Status {
		case hallmonitor.Verified:
			fmt.Fprintf(w, "signed by %s", res.Agent.ID)
		case hallmonitor.Unverified:
			// res.Agent is nil. res.Claimed is who the request says it is from.
			fmt.Fprintf(w, "signed, but not proven: %s", res.Reason)
		default:
			fmt.Fprint(w, "not signed, sender unknown")
		}
	})

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://example.com/", nil)
	hallmonitor.Middleware(monitor)(handler).ServeHTTP(w, r)
	fmt.Println(w.Body)
	// Output: not signed, sender unknown
}

func ExampleMonitor_Identify() {
	monitor, err := hallmonitor.New(hallmonitor.WithHostnames("example.com"))
	if err != nil {
		log.Fatal(err)
	}
	defer monitor.Close()

	r := httptest.NewRequest("GET", "https://example.com/", nil)
	fmt.Println(monitor.Identify(r).Status)
	// Output: unsigned
}

// Test a handler by giving it a Result. No keys or signatures are needed.
func ExampleNewContext() {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if res, _ := hallmonitor.FromContext(r.Context()); res.Agent != nil {
			fmt.Fprintf(w, "hello, %s", res.Agent.Name)
		}
	})

	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(hallmonitor.NewContext(r.Context(), hallmonitor.Result{
		Status: hallmonitor.Verified,
		Agent:  &hallmonitor.Agent{ID: "https://agent.example/keys", Name: "Example Agent"},
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	fmt.Println(w.Body)
	// Output: hello, Example Agent
}
