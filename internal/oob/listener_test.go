package oob

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestWaitForMarker_IgnoresStrayCallbacks verifies that a stray inbound request
// (no marker) does not consume the wait or get returned: the probe's own
// marker-bearing callback is delivered instead. Before WaitForMarker, the stray
// callback would be returned first and fire a false-positive SSRF finding.
func TestWaitForMarker_IgnoresStrayCallbacks(t *testing.T) {
	l := New()
	l.callbacks <- Callback{Method: "GET", URL: "/unrelated-scan"}
	l.callbacks <- Callback{Method: "POST", URL: "/batesian-abc123/jwks_uri"}

	cb, ok := l.WaitForMarker(context.Background(), time.Second, "batesian-abc123")
	if !ok {
		t.Fatal("expected the marker-matching callback to be delivered")
	}
	if cb.URL != "/batesian-abc123/jwks_uri" {
		t.Errorf("got callback %q, want the marker-bearing one", cb.URL)
	}
}

// TestWaitForMarker_NoMatchTimesOut verifies that a stray-only stream produces no
// hit, so an unrelated inbound request cannot be mistaken for a real callback.
func TestWaitForMarker_NoMatchTimesOut(t *testing.T) {
	l := New()
	l.callbacks <- Callback{Method: "GET", URL: "/stray-only"}

	if _, ok := l.WaitForMarker(context.Background(), 100*time.Millisecond, "batesian-xyz"); ok {
		t.Error("expected no hit when nothing matches the marker")
	}
}

// TestWaitForMarker_EmptyMarkerMatchesAny preserves the any-callback contract for
// an empty marker.
func TestWaitForMarker_EmptyMarkerMatchesAny(t *testing.T) {
	l := New()
	l.callbacks <- Callback{Method: "GET", URL: "/whatever"}

	if _, ok := l.WaitForMarker(context.Background(), time.Second, ""); !ok {
		t.Error("empty marker should match any callback")
	}
}

func TestListenerFiltersUnrelatedCallbacksBeforeQueueing(t *testing.T) {
	l := New()
	if _, err := l.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Stop(context.Background()) })
	l.ExpectMarker("/expected-")
	_, port, err := net.SplitHostPort(l.addr)
	if err != nil {
		t.Fatal(err)
	}
	base := "http://127.0.0.1:" + port
	for i := 0; i < 70; i++ {
		resp, err := http.Get(base + "/stray-" + strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	resp, err := http.Get(base + "/expected-1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cb, ok := l.WaitForMarker(context.Background(), time.Second, "/expected-")
	if !ok || cb.URL != "/expected-1" {
		t.Fatalf("matching callback was dropped after stray traffic: %+v", cb)
	}
}

func TestListenerRejectsOversizedHeaders(t *testing.T) {
	l := New()
	if _, err := l.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Stop(context.Background()) })
	l.ExpectMarker("/expected-")
	_, port, err := net.SplitHostPort(l.addr)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/expected-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Fill", strings.Repeat("x", 32<<10))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized callback returned HTTP %d", resp.StatusCode)
	}
	if _, ok := l.WaitForMarker(context.Background(), 20*time.Millisecond, "/expected-"); ok {
		t.Fatal("oversized callback entered the queue")
	}
}

// TestListener_StopResetsLifecycle pins two contracts: URL() is empty before
// any Start (a half-formed callback URL handed to a target would register a
// probe that can never fire), and after Stop the listener is reusable - a
// second Start binds a fresh, answering server instead of reporting the dead
// one's address.
func TestListener_StopResetsLifecycle(t *testing.T) {
	l := New()
	if got := l.URL(); got != "" {
		t.Fatalf("URL before Start = %q, want empty", got)
	}

	url1, err := l.Start()
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	if url1 == "" {
		t.Fatal("first start returned empty URL")
	}

	ctx := context.Background()
	if err := l.Stop(ctx); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if got := l.URL(); got != "" {
		t.Errorf("URL after Stop = %q, want empty", got)
	}

	url2, err := l.Start()
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if url2 == "" {
		t.Fatal("restart returned empty URL")
	}

	// The restarted server must actually answer.
	resp, err := http.Post(url2+"/probe", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("post to restarted listener: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("restarted listener answered HTTP %d, want 200", resp.StatusCode)
	}

	if err := l.Stop(ctx); err != nil {
		t.Errorf("second stop: %v", err)
	}
}

func TestListener_RepeatedStartReturnsSameURL(t *testing.T) {
	l := New()
	first, err := l.Start()
	if err != nil {
		t.Fatalf("first start: %v", err)
	}

	type startResult struct {
		url string
		err error
	}
	resultCh := make(chan startResult, 1)
	go func() {
		url, err := l.Start()
		resultCh <- startResult{url: url, err: err}
	}()

	select {
	case result := <-resultCh:
		if result.err != nil {
			t.Fatalf("second start: %v", result.err)
		}
		if result.url != first {
			t.Fatalf("second start URL = %q, want %q", result.url, first)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second start blocked")
	}

	if err := l.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

// TestListener_StopRepeatNeverReportsOwnDoubleClose drives the interleaving
// the single start/stop above only samples once: whether the serve goroutine
// has registered the listener before Stop runs decides which of Stop's two
// closes of the same fd observes it already shut, and the loser used to
// surface as Stop's return value. A CI run caught that as a 1-in-N flake
// ("close tcp: use of closed network connection"); the loop makes the
// assertion fire on every run and fails on revert.
func TestListener_StopRepeatNeverReportsOwnDoubleClose(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 25; i++ {
		l := New()
		if _, err := l.Start(); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		if err := l.Stop(ctx); err != nil {
			t.Fatalf("stop %d: %v", i, err)
		}
	}
}
