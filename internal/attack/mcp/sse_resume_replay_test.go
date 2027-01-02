package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

func sseRuleCtx() attack.RuleContext {
	return attack.RuleContext{ID: "mcp-sse-resume-replay-001", Name: "MCP SSE Resume Replay", Severity: "high", Remediation: "Scope replay to session."}
}

type sseLogEntry struct {
	eid, sid, data string
	deliverAt      time.Time
}

type resumeFixture struct {
	mu             sync.Mutex
	mode           string
	open           bool
	sessions       int
	sequence       int
	log            []sseLogEntry
	trace          []string
	closed         []string
	ordinary       map[string]int
	resumes        map[string]int
	owners         map[string]string
	subscribers    map[string]chan sseLogEntry
	broadcastReads map[string]int
	active         int
	maxActive      int
	requests       int
	cancel         context.CancelFunc
	streamSlot     chan struct{}
	earlySent      chan struct{}
	receiverReady  chan struct{}
	badInitialized bool
}

func newResumeFixture(t *testing.T, mode string) (*httptest.Server, *resumeFixture) {
	t.Helper()
	f := &resumeFixture{
		mode:           strings.TrimPrefix(mode, "open-"),
		open:           strings.HasPrefix(mode, "open-"),
		ordinary:       make(map[string]int),
		resumes:        make(map[string]int),
		owners:         make(map[string]string),
		subscribers:    make(map[string]chan sseLogEntry),
		broadcastReads: make(map[string]int),
		streamSlot:     make(chan struct{}, 1),
		earlySent:      make(chan struct{}),
		receiverReady:  make(chan struct{}),
	}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	return server, f
}

// All shared fixture state uses mu. Each handler owns its response writer.
func (f *resumeFixture) serve(w http.ResponseWriter, r *http.Request) {
	if f.mode == "single-worker" {
		select {
		case f.streamSlot <- struct{}{}:
			defer func() { <-f.streamSlot }()
		case <-r.Context().Done():
			return
		}
	}
	sid := r.Header.Get("Mcp-Session-Id")
	f.mu.Lock()
	f.requests++
	if f.mode == "header-auth" {
		tenant := r.Header.Get("X-Tenant")
		if (tenant != "A" && tenant != "B") || r.Header.Get("Authorization") != "" ||
			(sid != "" && f.owners[sid] != tenant) {
			f.mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	f.mu.Unlock()
	if r.Method == http.MethodDelete {
		f.mu.Lock()
		f.closed = append(f.closed, sid+":"+r.Header.Get("X-Tenant"))
		f.mu.Unlock()
		if f.mode == "delete-refused" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodPost {
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["method"] != "initialize" {
			if r.Header.Get("Mcp-Protocol-Version") != "2025-06-18" {
				f.mu.Lock()
				f.badInitialized = true
				f.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch f.mode {
			case "notification-rpc-error":
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"not initialized\"}}")
			case "notification-error":
				w.WriteHeader(http.StatusBadGateway)
			default:
				w.WriteHeader(http.StatusAccepted)
			}
			return
		}
		f.mu.Lock()
		if f.mode == "second-init-error" && f.sessions > 0 {
			f.mu.Unlock()
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		f.sessions++
		sid = fmt.Sprintf("sess-%d", f.sessions)
		if f.mode == "same-session" {
			sid = "sess-1"
		}
		f.trace = append(f.trace, "initialize:"+sid)
		f.owners[sid] = r.Header.Get("X-Tenant")
		f.mu.Unlock()
		if f.mode != "no-session" {
			w.Header().Set("Mcp-Session-Id", sid)
		}
		if f.mode == "init-error-with-session" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]interface{}{
				"protocolVersion": "2025-06-18",
				"serverInfo":      map[string]interface{}{"name": "resume-fixture", "version": "1"},
				"capabilities":    map[string]interface{}{},
			},
		})
		return
	}
	if r.Header.Get("Mcp-Protocol-Version") != "2025-06-18" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	if f.mode == "single-stream" && f.active != 0 {
		f.mu.Unlock()
		w.WriteHeader(http.StatusConflict)
		return
	}
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.active--
		f.mu.Unlock()
	}()

	checkpoint := r.Header.Get("Last-Event-ID")
	f.mu.Lock()
	if f.mode == "single-session" && sid != fmt.Sprintf("sess-%d", f.sessions) {
		f.mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if f.mode == "receiver-denied" && sid == "sess-2" {
		f.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if checkpoint == "" {
		f.ordinary[sid]++
		f.trace = append(f.trace, "ordinary:"+sid)
	} else {
		f.resumes[sid]++
		f.trace = append(f.trace, "resume:"+sid)
	}
	ordinary := f.ordinary[sid]
	resume := f.resumes[sid]
	f.mu.Unlock()
	if checkpoint != "" {
		f.replay(w, r, sid, checkpoint, resume)
		return
	}
	f.ordinaryStream(w, r, sid, ordinary)
}

// makeEvents is called with mu held. IDs are opaque and payloads name a session.
func (f *resumeFixture) makeEvents(sid string) []sseLogEntry {
	var events []sseLogEntry
	for i := 0; i < 2; i++ {
		f.sequence++
		event := sseLogEntry{
			eid:  fmt.Sprintf("evt-%s-%d", sid, f.sequence),
			sid:  sid,
			data: fmt.Sprintf("{\"sessionId\":%q,\"secret\":\"payload-%d\"}", sid, f.sequence),
		}
		switch f.mode {
		case "broadcast-on-connect":
			event.data = fmt.Sprintf("{\"sessionId\":%q,\"event\":\"stream_opened\",\"sequence\":%d}", sid, f.sequence)
		case "substring":
			event.data = "{\"notice\":\"contains sess-1 but is public\"}"
		case "incidental":
			event.data = "{\"notice\":\"sess-1\"}"
		case "private-then-public", "private-then-public-resume-error":
			if f.ordinary[sid] > 1 {
				event.data = fmt.Sprintf("{\"sessionId\":%q,\"notice\":\"public-%d\"}", sid, f.sequence)
			}
		}
		events = append(events, event)
		f.log = append(f.log, event)
	}
	if f.mode == "small-buffer" && len(f.log) > 4 {
		f.log = append([]sseLogEntry(nil), f.log[len(f.log)-4:]...)
	}
	return events
}

func (f *resumeFixture) writeEvent(w http.ResponseWriter, event sseLogEntry) {
	if f.mode == "multiline" {
		_, _ = fmt.Fprintf(w, "id: %s\ndata: %s\ndata:\n\n", event.eid, event.data)
	} else {
		_, _ = fmt.Fprintf(w, "id: %s\ndata: %s\n\n", event.eid, event.data)
	}
	w.(http.Flusher).Flush()
}

func (f *resumeFixture) ordinaryStream(w http.ResponseWriter, r *http.Request, sid string, count int) {
	if (f.mode == "a-empty-stream" && sid == "sess-1") ||
		(f.mode == "b-empty-stream" && sid == "sess-2") {
		w.Header().Set("Content-Type", "text/event-stream")
		return
	}
	if f.mode == "b-own-denied-cross-vuln" && sid == "sess-2" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if f.mode == "broadcast-on-connect" {
		// This server sends public notices only to its current subscriber.
		select {
		case f.streamSlot <- struct{}{}:
			defer func() { <-f.streamSlot }()
		case <-r.Context().Done():
			return
		}
	}

	if count == 1 {
		switch f.mode {
		case "stream-error", "receiver-error":
			if f.mode == "stream-error" || sid == "sess-2" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
		case "stream-unavailable":
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		case "stream-wrong-type":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{}"))
			return
		case "empty-stream":
			w.Header().Set("Content-Type", "text/event-stream")
			return
		}
	}
	if count > 1 {
		if f.mode == "buffered-burst" && sid == "sess-2" {
			select {
			case <-f.earlySent:
			case <-r.Context().Done():
				return
			}
		}
		if f.mode == "pre-ready-only" && sid == "sess-2" {
			select {
			case <-f.earlySent:
			case <-r.Context().Done():
				return
			}
			delay, cancel := context.WithTimeout(r.Context(), 100*time.Millisecond)
			<-delay.Done()
			cancel()
		}
		f.mu.Lock()
		cancel := f.cancel
		f.mu.Unlock()
		if f.mode == "cancel-confirmation" && cancel != nil {
			cancel()
			return
		}
		switch f.mode {
		case "control-error":
			w.WriteHeader(http.StatusBadGateway)
			return
		case "late-headers":
			// A emits its whole sample before B establishes its stream.
			if sid == "sess-2" {
				<-r.Context().Done()
				return
			}
		case "control-empty", "negative-controls-empty":
			w.Header().Set("Content-Type", "text/event-stream")
			return
		case "control-broken":
			w.Header().Set("Content-Length", "100000")
		}
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.(http.Flusher).Flush()
	if count > 1 && (f.mode == "headers-before-subscription" || f.mode == "buffered-burst") {
		if sid == "sess-2" {
			// Headers can arrive before this receiver subscribes.
			close(f.receiverReady)
			select {
			case <-f.earlySent:
			case <-r.Context().Done():
				return
			}
			delay, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
			<-delay.Done()
			cancel()
			f.mu.Lock()
			f.subscribers[sid] = make(chan sseLogEntry, 256)
			f.mu.Unlock()
			defer func() {
				f.mu.Lock()
				delete(f.subscribers, sid)
				f.mu.Unlock()
			}()
		} else {
			if f.mode == "headers-before-subscription" {
				select {
				case <-f.receiverReady:
				case <-r.Context().Done():
					return
				}
			}
			f.mu.Lock()
			var burst strings.Builder
			for i := 0; i < 16; i++ {
				for _, event := range f.makeEvents(sid) {
					fmt.Fprintf(&burst, "id: %s\ndata: %s\n\n", event.eid, event.data)
				}
			}
			f.mu.Unlock()
			// One write leaves multiple events in the client's scanner buffer.
			_, _ = fmt.Fprint(w, burst.String())
			w.(http.Flusher).Flush()
			close(f.earlySent)
		}
		<-r.Context().Done()
		return
	}
	if count > 1 && f.mode == "quiet-controls" {
		<-r.Context().Done()
		return
	}
	broadcast := f.mode == "broadcast-concurrent" || f.mode == "broadcast-different-ids" ||
		f.mode == "broadcast-mixed" || f.mode == "broadcast-deadline" ||
		strings.HasPrefix(f.mode, "private-then-public") || strings.HasPrefix(f.mode, "broadcast-original-")
	differentIDs := f.mode == "broadcast-different-ids" || f.mode == "broadcast-original-different-ids"
	if f.mode == "shared-history-private-live" || count > 1 && strings.HasPrefix(f.mode, "broadcast-original-") {
		// Send the original data too, so it can explain the first replay match.
		f.mu.Lock()
		snapshot := append([]sseLogEntry(nil), f.log...)
		f.mu.Unlock()
		for _, event := range snapshot {
			if differentIDs {
				event.eid = "receiver-" + event.eid
			}
			f.writeEvent(w, event)
		}
	}
	if count == 1 || !broadcast {
		f.mu.Lock()
		events := f.makeEvents(sid)
		if count == 1 && strings.HasPrefix(f.mode, "resume-partial-") {
			events = append(events, f.makeEvents(sid)...)
		}
		f.mu.Unlock()
		for _, event := range events {
			f.writeEvent(w, event)
		}
	}
	if count > 1 && f.mode == "pre-ready-only" && sid == "sess-1" {
		close(f.earlySent)
		<-r.Context().Done()
		return
	}
	if count == 1 && f.mode != "steady-events" && f.mode != "shared-history-private-live" {
		if f.open || f.mode == "single-worker" {
			<-r.Context().Done()
		}
		return
	}
	switch f.mode {
	case "broadcast-on-connect", "control-broken", "early-close", "late-headers", "small-buffer":
		return
	case "control-flood":
		for i := 0; i < 257; i++ {
			f.writeEvent(w, sseLogEntry{eid: fmt.Sprintf("extra-%d", i), data: "{}"})
		}
		return
	case "control-oversize":
		_, _ = fmt.Fprintf(w, "data: %s\n\n", strings.Repeat("x", 5<<20))
		return
	}

	inbox := make(chan sseLogEntry, 256)
	f.mu.Lock()
	f.subscribers[sid] = inbox
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.subscribers, sid)
		f.mu.Unlock()
	}()
	interval := 200 * time.Millisecond
	if f.mode == "broadcast-deadline" {
		interval = 50 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case event := <-inbox:
			if delay := time.Until(event.deliverAt); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-r.Context().Done():
					timer.Stop()
					return
				}
			}
			f.writeEvent(w, event)
			f.mu.Lock()
			f.broadcastReads[sid]++
			f.mu.Unlock()
		case <-ticker.C:
			f.mu.Lock()
			if broadcast && len(f.subscribers) < 2 {
				f.mu.Unlock()
				continue
			}
			fresh := f.makeEvents(sid)
			if broadcast {
				for receiver, channel := range f.subscribers {
					for _, event := range fresh {
						if f.mode == "broadcast-deadline" && receiver == "sess-2" {
							event.deliverAt = time.Now().Add(50 * time.Millisecond)
						}
						if differentIDs && receiver != sid {
							event.eid = "receiver-" + event.eid
							f.log = append(f.log, event)
						}
						select {
						case channel <- event:
						default:
							// A slow reader must not block the other handler.
						}
					}
				}
			}
			var private []sseLogEntry
			if f.mode == "broadcast-mixed" {
				private = f.makeEvents(sid)
			}
			f.mu.Unlock()
			if !broadcast {
				private = fresh
			}
			for _, event := range private {
				f.writeEvent(w, event)
			}
		}
	}
}

func (f *resumeFixture) replay(w http.ResponseWriter, r *http.Request, sid, checkpoint string, count int) {
	if count == 1 && (f.mode == "forward-resume-error" && sid == "sess-2" ||
		f.mode == "reverse-resume-error" && sid == "sess-1") {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	switch f.mode {
	case "resume-conflict":
		w.WriteHeader(http.StatusConflict)
		return
	case "resume-expired":
		w.WriteHeader(http.StatusNotFound)
		return
	case "resume-refused":
		w.WriteHeader(http.StatusForbidden)
		return
	case "resume-error":
		w.WriteHeader(http.StatusBadGateway)
		return
	case "resume-drop":
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return
	}
	if count > 1 && (f.mode == "second-resume-error" || f.mode == "private-then-public-resume-error" ||
		f.mode == "reverse-second-error" && sid == "sess-1") {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if f.mode == "resume-broken" || f.mode == "resume-partial-broken" {
		w.Header().Set("Content-Length", "100000")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.(http.Flusher).Flush()
	if f.mode == "resume-timeout" {
		<-r.Context().Done()
		return
	}
	if f.mode == "ignore" || count > 1 && f.mode == "second-resume-empty" {
		return
	}
	f.mu.Lock()
	snapshot := append([]sseLogEntry(nil), f.log...)
	f.mu.Unlock()
	start := -1
	for i, event := range snapshot {
		if event.eid == checkpoint {
			start = i
			break
		}
	}
	if start < 0 {
		return
	}
	sourceEvents := 0
	for i := start + 1; i < len(snapshot); i++ {
		event := snapshot[i]
		if strings.HasPrefix(f.mode, "resume-partial-") && event.sid == snapshot[start].sid {
			sourceEvents++
			if sourceEvents%2 == 0 {
				continue
			}
		}
		if (f.mode == "secure" || f.mode == "negative-controls-empty" ||
			f.mode == "forward-only" && sid == "sess-1" ||
			f.mode == "reverse-only" && sid == "sess-2") && event.sid != sid {
			continue
		}
		if f.mode == "mismatched-data" {
			event.data = "{}"
		}
		if f.mode == "mismatched-id" {
			event.eid = "wrong-" + event.eid
		}
		if f.mode == "single-stream" || f.mode == "single-worker" {
			// Flush this small replay only after the handler releases its slot.
			_, _ = fmt.Fprintf(w, "id: %s\ndata: %s\n\n", event.eid, event.data)
		} else {
			f.writeEvent(w, event)
		}
	}
	switch f.mode {
	case "resume-flood", "resume-partial-flood":
		for i := 0; i < 257; i++ {
			f.writeEvent(w, sseLogEntry{eid: fmt.Sprintf("extra-%d", i), data: "{}"})
		}
	case "resume-oversize", "resume-partial-oversize":
		_, _ = fmt.Fprintf(w, "data: %s\n\n", strings.Repeat("x", 5<<20))
	}
	if f.open || f.mode == "resume-timeout-after-match" || f.mode == "resume-partial-timeout" {
		<-r.Context().Done()
	}
}

// Slow scenarios share one parallel group.
// Use -parallel 64 to keep the whole SSE group under about twenty seconds.
func TestResume_TwoPhase(t *testing.T) {
	t.Parallel()
	type resumeCase struct {
		mode       string
		timeout    int
		high       string
		medium     string
		incomplete bool
		reason     string
		evidence   string
	}
	cases := []resumeCase{
		{mode: "open-vulnerable", high: "AB"},
		{mode: "open-steady-events", high: "AB"},
		{mode: "open-shared-history-private-live", high: "AB"},
		{mode: "open-secure"},
		{mode: "open-resume-expired", timeout: 1},
		{mode: "open-vulnerable", timeout: 1, medium: "AB", incomplete: true},
		{mode: "resume-timeout-after-match", high: "AB"},
		{mode: "vulnerable", high: "AB"},
		{mode: "delete-refused", high: "AB"},
		{mode: "broadcast-concurrent", medium: "AB", incomplete: true, evidence: "later events were also sent to the other session"},
		{mode: "broadcast-different-ids", medium: "AB", incomplete: true, evidence: "later events were also sent to the other session"},
		{mode: "broadcast-original-data", incomplete: true, reason: "matching data also appeared"},
		{mode: "broadcast-original-different-ids", incomplete: true, reason: "matching data also appeared"},
		{mode: "broadcast-mixed", medium: "AB", incomplete: true, evidence: "later events were also sent to the other session"},
		{mode: "private-then-public", medium: "AB", incomplete: true, evidence: "later events were also sent to the other session"},
		{mode: "private-then-public-resume-error", medium: "AB", incomplete: true, evidence: "later events were also sent to the other session"},
		{mode: "broadcast-on-connect", medium: "AB", incomplete: true},
		{mode: "single-stream", medium: "AB", incomplete: true},
		{mode: "single-worker", medium: "AB", incomplete: true},
		{mode: "single-session", medium: "A", incomplete: true},
		{mode: "receiver-denied", incomplete: true, reason: "session B SSE stream"},
		{mode: "a-empty-stream", medium: "B", incomplete: true, reason: "session A stream supplied no checkpoint"},
		{mode: "b-empty-stream", medium: "A", incomplete: true, reason: "session B stream supplied no checkpoint"},
		{mode: "b-own-denied-cross-vuln", medium: "A", incomplete: true, reason: "session B SSE stream"},
		{mode: "forward-resume-error", high: "B", incomplete: true, reason: "session B SSE resume"},
		{mode: "reverse-resume-error", high: "A", incomplete: true, reason: "session A SSE resume"},
		{mode: "small-buffer", medium: "AB", incomplete: true},
		{mode: "late-headers", medium: "AB", incomplete: true},
		{mode: "pre-ready-only", high: "B", medium: "A", incomplete: true},
		{mode: "quiet-controls", medium: "AB", incomplete: true},
		{mode: "early-close", medium: "AB", incomplete: true},
		{mode: "control-empty", medium: "AB", incomplete: true},
		{mode: "control-error", medium: "AB", incomplete: true},
		{mode: "control-broken", medium: "AB", incomplete: true},
		{mode: "control-flood", medium: "AB", incomplete: true},
		{mode: "control-oversize", medium: "AB", incomplete: true},
		{mode: "second-resume-error", medium: "AB", incomplete: true},
		{mode: "second-resume-empty", medium: "AB", incomplete: true},
		{mode: "reverse-second-error", high: "A", medium: "B", incomplete: true},
		{mode: "cancel-confirmation", medium: "AB", incomplete: true},
		{mode: "forward-only", high: "A"},
		{mode: "reverse-only", high: "B"},
		{mode: "resume-broken", high: "AB"},
		{mode: "resume-flood", high: "AB"},
		{mode: "resume-oversize", high: "AB"},
		{mode: "resume-partial-broken", medium: "AB", incomplete: true, reason: "session B SSE resume"},
		{mode: "resume-partial-flood", medium: "AB", incomplete: true, reason: "session B SSE resume"},
		{mode: "resume-partial-oversize", medium: "AB", incomplete: true, reason: "session B SSE resume"},
		{mode: "resume-partial-timeout", high: "AB"},
		{mode: "multiline", high: "AB"},
		{mode: "secure"},
		{mode: "negative-controls-empty"},
		{mode: "ignore"},
		{mode: "mismatched-data"},
		{mode: "mismatched-id"},
		{mode: "resume-expired"},
		{mode: "resume-refused"},
		{mode: "resume-timeout"},
		{mode: "resume-conflict", incomplete: true, reason: "session B SSE resume"},
		{mode: "resume-error", incomplete: true, reason: "session B SSE resume"},
		{mode: "resume-drop", incomplete: true, reason: "session B SSE resume"},
		{mode: "substring", incomplete: true},
		{mode: "incidental", incomplete: true},
		{mode: "empty-stream", incomplete: true, reason: "no checkpoint"},
		{mode: "stream-error", incomplete: true, reason: "session A SSE stream"},
		{mode: "stream-unavailable", incomplete: true, reason: "no SSE stream"},
		{mode: "stream-wrong-type", incomplete: true, reason: "session A SSE stream"},
		{mode: "receiver-error", high: "A", incomplete: true, reason: "session B SSE stream"},
		{mode: "notification-error", incomplete: true, reason: "initialized notification"},
		{mode: "notification-rpc-error", incomplete: true, reason: "initialized notification"},
		{mode: "second-init-error", incomplete: true, reason: "second distinct session"},
		{mode: "same-session", incomplete: true, reason: "second distinct session"},
		{mode: "no-session", incomplete: true, reason: "no session ID"},
		{mode: "init-error-with-session", incomplete: true},
	}
	for range 3 {
		for _, mode := range []string{"broadcast-deadline", "headers-before-subscription", "buffered-burst"} {
			cases = append(cases, resumeCase{mode: mode, medium: "AB", incomplete: true})
		}
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/timeout=%d", tc.mode, tc.timeout), func(t *testing.T) {
			t.Parallel()
			server, fixture := newResumeFixture(t, tc.mode)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fixture.mu.Lock()
			fixture.cancel = cancel
			fixture.mu.Unlock()
			timeout := tc.timeout
			if timeout == 0 {
				timeout = 5
			}
			started := time.Now()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(ctx,
				server.URL+"?token=endpoint-query", attack.Options{TimeoutSeconds: timeout})
			if time.Since(started) > 20*time.Second {
				t.Errorf("SSE case exceeded its time budget")
			}
			if errors.Is(err, attack.ErrInconclusive) != tc.incomplete || !tc.incomplete && err != nil {
				t.Fatalf("findings=%+v err=%v, want incomplete=%t", findings, err, tc.incomplete)
			}
			if tc.reason != "" && (err == nil || !strings.Contains(err.Error(), tc.reason)) {
				t.Errorf("incomplete reason = %v, want %q", err, tc.reason)
			}
			assertResumeFindings(t, findings, tc.high, tc.medium)
			if tc.evidence != "" && !strings.Contains(fmt.Sprint(findings), tc.evidence) {
				t.Errorf("missing evidence %q: %+v", tc.evidence, findings)
			}
			if strings.Contains(fmt.Sprintf("%+v", findings), "endpoint-query") {
				t.Errorf("findings exposed endpoint query: %+v", findings)
			}
			report := fmt.Sprintf("%+v %v", findings, err)
			for _, secret := range []string{"sess-1", "sess-2", "evt-", "payload-", "\"secret\""} {
				if strings.Contains(report, secret) {
					t.Errorf("report exposed %q: %s", secret, report)
				}
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if fixture.badInitialized {
				t.Error("notifications/initialized omitted the negotiated protocol version")
			}
			if fixture.requests > 14 {
				t.Errorf("got %d requests, want at most 14", fixture.requests)
			}
			created := fixture.sessions
			if tc.mode == "same-session" {
				created = 1
			}
			if tc.mode != "no-session" && len(fixture.closed) != created {
				t.Errorf("session cleanup: created=%d closed=%v", fixture.sessions, fixture.closed)
			}
			if tc.mode == "no-session" && len(fixture.closed) != 0 {
				t.Errorf("deleted a session without an ID: %v", fixture.closed)
			}
			if tc.mode != "no-session" && tc.mode != "init-error-with-session" {
				var wantClosed []string
				for i := created; i > 0; i-- {
					wantClosed = append(wantClosed, fmt.Sprintf("sess-%d:", i))
				}
				if !reflect.DeepEqual(fixture.closed, wantClosed) {
					t.Errorf("closed sessions = %v, want %v", fixture.closed, wantClosed)
				}
			}
			if fixture.sessions == 2 && tc.mode != "same-session" && tc.mode != "receiver-denied" {
				both := tc.mode != "receiver-error" && tc.mode != "single-session" &&
					tc.mode != "a-empty-stream" && tc.mode != "b-empty-stream" && tc.mode != "b-own-denied-cross-vuln"
				assertResumeOrder(t, fixture.trace, both)
			}
			if tc.mode == "broadcast-concurrent" {
				for _, sid := range []string{"sess-1", "sess-2"} {
					if fixture.broadcastReads[sid] < 2 {
						t.Errorf("concurrent broadcast did not reach %s", sid)
					}
				}
			}
			if tc.mode == "headers-before-subscription" || tc.mode == "buffered-burst" {
				if fixture.resumes["sess-1"] != 1 || fixture.resumes["sess-2"] != 1 {
					t.Errorf("early events supplied confirmation markers: %v", fixture.resumes)
				}
			}
			if tc.mode == "single-stream" && fixture.maxActive != 1 {
				t.Errorf("single-stream fixture allowed %d streams", fixture.maxActive)
			}
			if tc.mode == "negative-controls-empty" {
				if fixture.ordinary["sess-1"] != 1 || fixture.ordinary["sess-2"] != 1 {
					t.Errorf("negative resumes opened unnecessary controls: %v", fixture.ordinary)
				}
			}
			if tc.timeout == 1 && (fixture.resumes["sess-1"] == 0 || fixture.resumes["sess-2"] == 0) {
				t.Errorf("client deadline discarded the source events")
			}
		})
	}
}

func assertResumeFindings(t *testing.T, findings []attack.Finding, high, medium string) {
	t.Helper()
	wantCount := 0
	for _, directions := range []string{high, medium} {
		if directions != "" {
			wantCount++
		}
	}
	if len(findings) != wantCount {
		t.Fatalf("got findings=%+v, want high=%q medium=%q", findings, high, medium)
	}
	for _, finding := range findings {
		directions := medium
		if finding.Confidence == attack.ConfirmedExploit {
			directions = high
			if finding.Severity != "high" {
				t.Errorf("confirmed severity: %+v", finding)
			}
		} else if finding.Confidence != attack.RiskIndicator || finding.Severity != "medium" ||
			!strings.Contains(finding.Description, "Manual verification") {
			t.Errorf("indicator verdict: %+v", finding)
		}
		for _, direction := range []struct{ label, evidence string }{
			{"A", "B resumed from A's checkpoint: yes"},
			{"B", "A resumed from B's checkpoint: yes"},
		} {
			if strings.Contains(finding.Evidence, direction.evidence) != strings.Contains(directions, direction.label) {
				t.Errorf("wrong direction: high=%q medium=%q finding=%+v", high, medium, finding)
			}
		}
	}
}

func assertResumeOrder(t *testing.T, trace []string, both bool) {
	t.Helper()
	want := []string{"initialize:sess-1", "ordinary:sess-1", "initialize:sess-2", "ordinary:sess-2"}
	if len(trace) < len(want) || !reflect.DeepEqual(trace[:len(want)], want) {
		t.Errorf("source capture order: %v", trace)
		return
	}
	seen := map[string]bool{}
	for _, request := range trace[4:] {
		if strings.HasPrefix(request, "ordinary:") {
			if both && (!seen["resume:sess-1"] || !seen["resume:sess-2"]) || !both && len(seen) == 0 {
				t.Errorf("control preceded the first resumes: %v", trace)
			}
			break
		}
		seen[request] = true
	}
}

func TestResume_PrincipalsAndRedaction(t *testing.T) {
	t.Parallel()
	for _, single := range []bool{false, true} {
		t.Run(fmt.Sprintf("single=%t", single), func(t *testing.T) {
			t.Parallel()
			server, fixture := newResumeFixture(t, "header-auth")
			principals := []attack.Principal{
				{Name: "A", Headers: map[string]string{"X-Tenant": "A", "Last-Event-ID": "not-a-checkpoint"}},
				{Name: "B", Headers: map[string]string{"X-Tenant": "B"}},
			}
			if single {
				principals = principals[:1]
			}
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(),
				server.URL, attack.Options{TimeoutSeconds: 5, Token: "unused-global-token", Principals: principals})
			if err != nil {
				t.Fatal(err)
			}
			assertResumeFindings(t, findings, "AB", "")
			want := []string{"sess-2:B", "sess-1:A"}
			if single {
				want[0] = "sess-2:A"
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if !reflect.DeepEqual(fixture.closed, want) {
				t.Errorf("cleanup used wrong credentials: %v", fixture.closed)
			}
			if strings.Contains(fmt.Sprint(findings), "unused-global-token") {
				t.Error("report exposed credentials")
			}
		})
	}
}

func TestResume_RejectedTargets(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	for _, target := range []string{
		server.URL,
		server.URL + "?token=query-secret#fragment-secret",
		strings.Replace(server.URL, "://", "://user-secret:password-secret@", 1),
	} {
		findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(),
			target, attack.Options{TimeoutSeconds: 1})
		if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
			t.Fatalf("rejected target: findings=%+v err=%v", findings, err)
		}
		for _, secret := range []string{"query-secret", "fragment-secret", "user-secret", "password-secret"} {
			if strings.Contains(fmt.Sprint(findings, err), secret) {
				t.Errorf("report exposed %q", secret)
			}
		}
	}
}
