package main

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cabmorris/hallmonitor"
)

// metrics counts results and writes them in the Prometheus text format. It has
// no label for the agent: clients choose agent URLs, so that label could take
// any number of values.
type metrics struct {
	requests       sync.Map // outcome to *atomic.Uint64
	upstreamErrors atomic.Uint64
	buckets        []atomic.Uint64 // one per bound, and one above them
	nanos          atomic.Uint64
}

type outcome struct{ status, reason string }

// bounds are the histogram's upper bounds in seconds. The low ones separate
// cached checks. The high ones show requests that waited for a fetch.
var bounds = []float64{0.000001, 0.00001, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.01, 0.1, 0.25, 0.5, 1, 2.5}

func newMetrics() *metrics {
	return &metrics{buckets: make([]atomic.Uint64, len(bounds)+1)}
}

// identify runs monitor on r and records the outcome.
func (m *metrics) identify(monitor *hallmonitor.Monitor, r *http.Request) hallmonitor.Result {
	start := time.Now()
	res := monitor.Identify(r)
	took := time.Since(start)
	m.nanos.Add(uint64(took))
	m.buckets[sort.SearchFloat64s(bounds, took.Seconds())].Add(1)
	key := outcome{res.Status.String(), res.Reason}
	c, ok := m.requests.Load(key)
	if !ok {
		c, _ = m.requests.LoadOrStore(key, new(atomic.Uint64))
	}
	c.(*atomic.Uint64).Add(1)
	return res
}

func (m *metrics) serve(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	b.WriteString("# HELP hallmonitor_requests_total Requests identified, by result.\n# TYPE hallmonitor_requests_total counter\n")
	var lines []string
	m.requests.Range(func(k, v any) bool {
		o := k.(outcome)
		lines = append(lines, fmt.Sprintf("hallmonitor_requests_total{status=%q,reason=%q} %d\n", o.status, o.reason, v.(*atomic.Uint64).Load()))
		return true
	})
	sort.Strings(lines)
	b.WriteString(strings.Join(lines, ""))

	b.WriteString("# HELP hallmonitor_identify_duration_seconds Time to identify a request, including any key fetch.\n# TYPE hallmonitor_identify_duration_seconds histogram\n")
	var total uint64
	for i, bound := range bounds {
		total += m.buckets[i].Load()
		fmt.Fprintf(&b, "hallmonitor_identify_duration_seconds_bucket{le=\"%s\"} %d\n", strconv.FormatFloat(bound, 'g', -1, 64), total)
	}
	total += m.buckets[len(bounds)].Load()
	fmt.Fprintf(&b, "hallmonitor_identify_duration_seconds_bucket{le=\"+Inf\"} %d\n", total)
	fmt.Fprintf(&b, "hallmonitor_identify_duration_seconds_sum %g\n", time.Duration(m.nanos.Load()).Seconds())
	fmt.Fprintf(&b, "hallmonitor_identify_duration_seconds_count %d\n", total)

	b.WriteString("# HELP hallmonitor_upstream_errors_total Requests that could not be passed to the upstream.\n# TYPE hallmonitor_upstream_errors_total counter\n")
	fmt.Fprintf(&b, "hallmonitor_upstream_errors_total %d\n", m.upstreamErrors.Load())

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprint(w, b.String())
}
