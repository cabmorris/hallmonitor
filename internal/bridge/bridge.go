// Package bridge gives this module's commands access to parts of the root
// package that are not in its public API. The root package fills in the
// variables when it is initialized.
package bridge

// Ready returns a channel that is closed once the registry's key directories
// have been requested. Its argument is a *hallmonitor.Identifier.
var Ready func(identifier any) <-chan struct{}
