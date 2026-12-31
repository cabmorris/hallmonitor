// Package bridge gives this module's commands access to parts of the root
// package that are not in its public API. The root package fills in the
// variables when it is initialized.
package bridge

// Ready returns a channel that is closed once the registry's key directories and
// address lists have been requested. Its argument is a *hallmonitor.Monitor.
var Ready func(monitor any) <-chan struct{}

// SetAddresses gives a *hallmonitor.Monitor the content of an address list, in
// place of a download. Only tests use it.
var SetAddresses func(monitor any, url string, list []byte) error

// RegistryURL is where a Monitor downloads newer versions of the registry. It is
// the repository's main branch, so merging a change publishes it. Tests empty
// it.
var RegistryURL = "https://raw.githubusercontent.com/cabmorris/hallmonitor/main/yearbook/agents.json"

// Registry is the built-in registry file that New reads. Tests replace it, so
// that they make no network calls.
var Registry []byte
