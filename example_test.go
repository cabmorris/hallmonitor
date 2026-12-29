package hallmonitor_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/cabmorris/hallmonitor"
)

func Example() {
	id, err := hallmonitor.New(hallmonitor.WithHostnames("example.com"))
	if err != nil {
		log.Fatal(err)
	}
	defer id.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := hallmonitor.FromContext(r.Context())
		switch res.Status {
		case hallmonitor.Verified:
			fmt.Fprintf(w, "signed by %s", res.Agent.ID)
		case hallmonitor.Unverified:
			// res.Agent is only a claim here.
			fmt.Fprintf(w, "signed, but not proven: %s", res.Reason)
		default:
			fmt.Fprint(w, "not signed, sender unknown")
		}
	})

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://example.com/", nil)
	hallmonitor.Middleware(id)(handler).ServeHTTP(w, r)
	fmt.Println(w.Body)
	// Output: not signed, sender unknown
}

func ExampleIdentifier_Identify() {
	id, err := hallmonitor.New()
	if err != nil {
		log.Fatal(err)
	}
	defer id.Close()

	r := httptest.NewRequest("GET", "https://example.com/", nil)
	fmt.Println(id.Identify(r).Status)
	// Output: unsigned
}
