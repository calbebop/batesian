// Package oob captures out-of-band HTTP callbacks for attack probes.
//
// Limitations: the local listener only works when the target A2A server can reach
// the Batesian host (e.g., same network, or target is on the public internet with a
// routable IP). For testing targets that cannot reach the scanning host, use an
// external OOB server (--oob-url flag) instead.
//
// The listener binds all interfaces. Rules arm a per-probe marker before sending
// a callback URL; WaitForMarker checks the marker again when reading the queue.
package oob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Callback holds the data captured from an incoming OOB callback request.
type Callback struct {
	Method  string
	URL     string
	Headers http.Header
	Body    []byte
}

// Listener is a local HTTP server that captures incoming requests.
type Listener struct {
	server    *http.Server
	ln        net.Listener
	addr      string
	callbacks chan Callback
	mu        sync.Mutex
	started   bool
	markerMu  sync.RWMutex
	marker    string
}

// New creates a Listener that will bind to a random available port on all interfaces.
func New() *Listener {
	l := &Listener{
		callbacks: make(chan Callback, 64),
	}
	return l
}

// Start binds the listener to a port and begins serving.
// Returns the base URL to register as the callback (e.g. "http://10.0.0.5:54321").
func (l *Listener) Start() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.started {
		return l.urlLocked(), nil
	}

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return "", fmt.Errorf("oob listener: binding port: %w", err)
	}
	l.addr = ln.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc("/", l.handleCallback)

	srv := &http.Server{
		Handler:        mux,
		ReadTimeout:    5 * time.Second,
		WriteTimeout:   5 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	l.server = srv
	l.ln = ln

	go func() {
		// The local copy matters: a fast Stop between here and the first
		// accept nils l.server, and a Serve on a nil server panics.
		_ = srv.Serve(ln)
	}()

	l.started = true
	return l.urlLocked(), nil
}

// URL returns the base URL of the listener, or the empty string before a
// successful Start: without a bound port there is no usable callback URL,
// and handing the target a half-formed one would register a probe that can
// never fire. The outbound IP is detected by dialing a well-known external
// address; hosts with no outbound route fall back to 127.0.0.1.
func (l *Listener) URL() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.urlLocked()
}

// urlLocked is URL for callers already holding l.mu (Start reports the URL
// it just bound).
func (l *Listener) urlLocked() string {
	if l.addr == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(l.addr)
	if err != nil {
		return ""
	}
	ip := outboundIP()
	return fmt.Sprintf("http://%s:%s", ip, port)
}

// ExpectMarker drops unrelated requests before they enter the callback queue.
func (l *Listener) ExpectMarker(marker string) {
	l.markerMu.Lock()
	l.marker = marker
	l.markerMu.Unlock()
}

// WaitForMarker blocks until a callback whose request URI contains marker
// arrives, the context is cancelled, or timeout elapses. Callbacks that do not
// contain the marker (stray inbound requests from other hosts, port scanners,
// and the like) are ignored, so an unrelated request cannot consume the wait or
// be mistaken for this probe's own callback. An empty marker matches any
// callback. The timeout bounds the whole wait, not each ignored callback.
func (l *Listener) WaitForMarker(ctx context.Context, timeout time.Duration, marker string) (*Callback, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case cb := <-l.callbacks:
			if marker == "" || strings.Contains(cb.URL, marker) {
				return &cb, true
			}
			// Non-matching stray callback: keep waiting within the same window.
		case <-timer.C:
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

// Stop shuts down the HTTP server and resets the listener so a subsequent
// Start binds a fresh port. Without the reset, a reused Listener reported
// its old URL as if a server still answered there - callbacks would then
// silently never arrive.
func (l *Listener) Stop(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.server == nil {
		return nil
	}
	// Closing the listener first makes Shutdown decisive even when the serve
	// goroutine has not reached Accept yet - without it, the open port would
	// survive a restart racing this call.
	if l.ln != nil {
		_ = l.ln.Close()
	}
	err := l.server.Shutdown(ctx)
	// When the serve goroutine registered the listener before this call ran,
	// Shutdown closes it a second time and reports the fd already closed by
	// the line above. That is this function's own two closes of one listener,
	// not a shutdown failure: only this call ever closes the fd, so ErrClosed
	// here can mean nothing else. The lifecycle test asserts on Stop's error,
	// which is how this surfaced as a CI flake rather than a silent one.
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	l.server = nil
	l.ln = nil
	l.addr = ""
	l.started = false
	l.markerMu.Lock()
	l.marker = ""
	l.markerMu.Unlock()
	return err
}

func (l *Listener) handleCallback(w http.ResponseWriter, r *http.Request) {
	l.markerMu.RLock()
	marker := l.marker
	l.markerMu.RUnlock()
	if marker != "" && !strings.Contains(r.RequestURI, marker) {
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16)) //nolint:errcheck // best-effort; partial body still valuable
	cb := Callback{
		Method:  r.Method,
		URL:     r.RequestURI,
		Headers: r.Header.Clone(),
		Body:    body,
	}
	select {
	case l.callbacks <- cb:
	default:
		// Channel full - drop (shouldn't happen in practice with buffer=64).
	}
	w.WriteHeader(http.StatusOK)
}

// outboundIP returns the preferred outbound IP address of the current host.
// It dials a well-known external address (8.8.8.8:80) without actually sending data.
func outboundIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}
