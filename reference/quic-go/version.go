package main

import "runtime/debug"

// quicGoVersion is the quic-go module version compiled in, e.g. "v0.66.0".
func quicGoVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/quic-go/quic-go" {
				return dep.Version
			}
		}
	}
	return "unknown"
}
