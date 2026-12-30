package main

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/cabmorris/hallmonitor"
)

// The headers mirror hallmonitor.Result. Their names are fixed. The agent
// headers describe a proven agent only. An unproven one has a single header with
// a different name, so that an application cannot confuse the two.
const (
	headerPrefix   = "Hallmonitor-"
	headerStatus   = "Hallmonitor-Status"
	headerMethod   = "Hallmonitor-Method"
	headerReason   = "Hallmonitor-Reason"
	headerAgentID  = "Hallmonitor-Agent-Id"
	headerName     = "Hallmonitor-Agent-Name"
	headerOperator = "Hallmonitor-Agent-Operator"
	headerListed   = "Hallmonitor-Agent-Listed"
	headerClaimed  = "Hallmonitor-Claimed-Agent-Id"
)

// stripHeaders removes every Hallmonitor-* header a client sent. It also
// removes spellings with underscores, because CGI and WSGI servers give
// Hallmonitor_Status and Hallmonitor-Status the same variable name.
func stripHeaders(h http.Header) {
	for name := range h {
		if len(name) >= len(headerPrefix) &&
			strings.EqualFold(strings.ReplaceAll(name[:len(headerPrefix)], "_", "-"), headerPrefix) {
			delete(h, name)
		}
	}
}

// setHeaders writes res to h. Every header is set, with an empty value when it
// does not apply. A proxy that copies the headers onto a request then replaces
// all of the client's, and not only the ones that have a value.
func setHeaders(h http.Header, res hallmonitor.Result) {
	var agent hallmonitor.Agent
	listed, claimed := "", ""
	if res.Agent != nil {
		agent = *res.Agent
		listed = strconv.FormatBool(agent.Listed)
	}
	if res.Claimed != nil {
		claimed = res.Claimed.ID
	}
	h.Set(headerStatus, res.Status.String())
	h.Set(headerMethod, res.Method)
	h.Set(headerReason, res.Reason)
	h.Set(headerAgentID, agent.ID)
	h.Set(headerName, agent.Name)
	h.Set(headerOperator, agent.Operator)
	h.Set(headerListed, listed)
	h.Set(headerClaimed, claimed)
}
