package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	module := func(version string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: version}}
	}
	for _, tc := range []struct {
		name, injected string
		info           *debug.BuildInfo
		want           string
	}{
		{"release build keeps injected version", "1.9.0", module("v1.8.2"), "1.9.0"},
		{"go install uses module version", "dev", module("v1.9.0"), "1.9.0"},
		{"go install of a commit uses pseudo-version", "dev", module("v1.8.3-0.20270102080000-b7584c5abcde"), "1.8.3-0.20270102080000-b7584c5abcde"},
		{"unversioned build stays dev", "dev", module("(devel)"), "dev"},
		{"empty module version stays dev", "dev", module(""), "dev"},
		{"missing build info stays dev", "dev", nil, "dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.injected, tc.info); got != tc.want {
				t.Fatalf("resolveVersion() = %q, want %q", got, tc.want)
			}
		})
	}
}
