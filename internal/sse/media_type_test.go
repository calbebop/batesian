package sse

import "testing"

func TestIsEventStreamContentType(t *testing.T) {
	for _, tc := range []struct {
		contentType string
		want        bool
	}{
		{"text/event-stream", true},
		{"TEXT/EVENT-STREAM; Charset=UTF-8", true},
		{`text/event-stream; note="one;two"`, true},
		{`application/json; note="text/event-stream"`, false},
		{"text/event-stream-extra", false},
		{"text/event-stream; charset=", false},
		{"", false},
	} {
		if got := IsEventStreamContentType(tc.contentType); got != tc.want {
			t.Errorf("Content-Type %q: got %t, want %t", tc.contentType, got, tc.want)
		}
	}
}
