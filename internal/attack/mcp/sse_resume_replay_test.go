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
	eid  string
	sid  string
	data string
}

// resumeServer models an MCP Streamable HTTP server with SSE resumption.
// mode selects replay scoping on a Last-Event-ID resume:
//   - "vulnerable": replays ALL buffered events after the id, any session
//   - "secure":     replays only the requesting session's own events
//   - "ignore":     never replays (no resumption support)
func resumeServer(t *testing.T, mode string) *httptest.Server {
	return resumeServerWithCleanup(t, mode, nil)
}

func resumeServerWithCleanup(t *testing.T, mode string, closed *[]string) *httptest.Server {
	t.Helper()
	keepOpen := strings.HasPrefix(mode, "open-")
	mode = strings.TrimPrefix(mode, "open-")
	var mu sync.Mutex
	var sessionCounter, eventCounter int
	var log []sseLogEntry
	sessionOwners := map[string]string{}
	var broadcastSID string
	switch mode {
	case "broadcast-a", "broadcast-different-ids", "broadcast-mixed", "broadcast-concurrent", "broadcast-before-receiver", "broadcast-gap":
		broadcastSID = "sess-1"
	case "broadcast-b", "broadcast-late", "broadcast-ignores-checkpoint":
		broadcastSID = "sess-2"
	}
	bothStreams := make(chan struct{})
	var ordinaryStreams int
	ordinaryBySession := map[string]int{}
	streamSlot := make(chan struct{}, 1)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "single-worker" || mode == "broadcast-on-connect" || mode == "single-stream" && r.Method == http.MethodGet {
			select {
			case streamSlot <- struct{}{}:
				defer func() { <-streamSlot }()
			default:
				if mode == "single-stream" {
					w.WriteHeader(http.StatusConflict)
					return
				}
				select {
				case streamSlot <- struct{}{}:
					defer func() { <-streamSlot }()
				case <-r.Context().Done():
					return
				}
			}
		}
		if mode == "header-auth" {
			who := r.Header.Get("X-Tenant")
			if (who != "A" && who != "B") || r.Header.Get("Authorization") != "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
				mu.Lock()
				owner := sessionOwners[sid]
				mu.Unlock()
				if owner != who {
					w.WriteHeader(http.StatusForbidden)
					return
				}
			} else if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		if r.Method == http.MethodDelete {
			if closed != nil {
				mu.Lock()
				*closed = append(*closed, r.Header.Get("Mcp-Session-Id")+":"+r.Header.Get("X-Tenant"))
				mu.Unlock()
			}
			if mode == "delete-refused" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost {
			var req map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&req)
			method, _ := req["method"].(string)
			id := req["id"]
			w.Header().Set("Content-Type", "application/json")
			switch method {
			case "initialize":
				mu.Lock()
				if mode == "second-init-error" && sessionCounter > 0 {
					mu.Unlock()
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				sessionCounter++
				sid := fmt.Sprintf("sess-%d", sessionCounter)
				if mode == "same-session" {
					sid = "sess-1"
				}
				sessionOwners[sid] = r.Header.Get("X-Tenant")
				mu.Unlock()
				if mode != "no-session" {
					w.Header().Set("Mcp-Session-Id", sid)
				}
				if mode == "init-error-with-session" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": id,
					"result": map[string]interface{}{
						"protocolVersion": "2025-06-18",
						"serverInfo":      map[string]interface{}{"name": "resume-fixture", "version": "1.0"},
						"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
					},
				})
			case "notifications/initialized":
				if mode == "notification-error" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if mode == "notification-rpc-error" {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": nil,
						"error": map[string]interface{}{"code": -32600, "message": "Not initialized"},
					})
					return
				}
				if got := r.Header.Get("Mcp-Protocol-Version"); got != "2025-06-18" {
					t.Errorf("initialized version = %q, want 2025-06-18", got)
				}
				w.WriteHeader(http.StatusAccepted)
			default:
				w.WriteHeader(http.StatusAccepted)
			}
			return
		}

		// GET => SSE stream.
		if r.Header.Get("Mcp-Protocol-Version") != "2025-06-18" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sid := r.Header.Get("Mcp-Session-Id")
		leid := r.Header.Get("Last-Event-ID")
		mu.Lock()
		latestSession := fmt.Sprintf("sess-%d", sessionCounter)
		if leid == "" {
			ordinaryBySession[sid]++
		}
		ordinaryCount := ordinaryBySession[sid]
		mu.Unlock()
		if mode == "single-session" && sid != latestSession {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if mode == "b-get-denied" && sid == "sess-2" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if leid == "" {
			if mode == "quiet-controls" && ordinaryCount > 1 {
				w.Header().Set("Content-Type", "text/event-stream")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			if mode == "b-initial-error-cross-vuln" && sid == "sess-2" && ordinaryCount == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if sid == "sess-2" && ordinaryCount > 1 {
				switch mode {
				case "control-error":
					w.WriteHeader(http.StatusBadGateway)
					return
				case "control-empty":
					w.Header().Set("Content-Type", "text/event-stream")
					return
				case "control-timeout":
					w.Header().Set("Content-Type", "text/event-stream")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				case "control-broken":
					w.Header().Set("Content-Length", "100000")
				}
			}
			if mode == "broadcast-concurrent" {
				mu.Lock()
				ordinaryStreams++
				if ordinaryStreams == 2 {
					close(bothStreams)
				}
				mu.Unlock()
				// Cancellation releases a sequential reader instead of hanging the server.
				select {
				case <-bothStreams:
				case <-r.Context().Done():
					// No broadcast was observed; this is an incomplete source sample.
					return
				}
			}
			if (mode == "a-empty-stream" && sid == "sess-1") ||
				(mode == "b-empty-stream" && sid == "sess-2") ||
				((mode == "broadcast-late" || mode == "broadcast-ignores-checkpoint") && sid == "sess-1" && ordinaryCount == 1) ||
				(mode == "broadcast-before-receiver" && sid == "sess-2" && ordinaryCount == 1) ||
				(mode == "broadcast-gap" && sid == "sess-2") {
				w.Header().Set("Content-Type", "text/event-stream")
				if keepOpen {
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}
				return
			}
			if mode == "b-own-denied-cross-vuln" && sid == "sess-2" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if sid == "sess-2" {
				switch mode {
				case "b-own-bad-request-cross-vuln":
					w.WriteHeader(http.StatusBadRequest)
					return
				case "b-own-rate-limit-cross-vuln":
					w.WriteHeader(http.StatusTooManyRequests)
					return
				case "b-own-timeout-cross-vuln":
					<-r.Context().Done()
					return
				case "b-own-error-cross-vuln":
					w.WriteHeader(http.StatusBadGateway)
					return
				case "b-own-conflict-cross-vuln":
					w.WriteHeader(http.StatusConflict)
					return
				}
			}
			switch mode {
			case "stream-error":
				w.WriteHeader(http.StatusBadGateway)
				return
			case "stream-unavailable":
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			case "empty-stream":
				w.Header().Set("Content-Type", "text/event-stream")
				return
			case "stream-wrong-type":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
				return
			}
		} else {
			if (mode == "forward-resume-error" && sid == "sess-2") ||
				(mode == "reverse-resume-error" && sid == "sess-1") {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			switch mode {
			case "resume-conflict":
				w.WriteHeader(http.StatusConflict)
				return
			case "resume-expired":
				w.WriteHeader(http.StatusNotFound)
				return
			case "resume-broken":
				w.Header().Set("Content-Length", "100000")
			case "resume-error":
				w.WriteHeader(http.StatusBadGateway)
				return
			case "resume-drop":
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Errorf("hijack: %v", err)
					return
				}
				_ = conn.Close()
				return
			case "resume-refused":
				w.WriteHeader(http.StatusForbidden)
				return
			case "resume-timeout":
				w.Header().Set("Content-Type", "text/event-stream")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		if keepOpen {
			flusher.Flush()
			defer func() { <-r.Context().Done() }()
		}
		writeEvent := func(eid, data string) {
			fmt.Fprintf(w, "id: %s\ndata: %s\n\n", eid, data)
			if flusher != nil {
				flusher.Flush()
			}
		}

		if leid == "" {
			// Emit two session-specific events with OPAQUE (non-numeric) ids, so a
			// resume from the first event's id can replay the second. Real MCP SDKs
			// mint opaque ids; the spec does not guarantee numeric ones.
			mu.Lock()
			var fresh []sseLogEntry
			if mode == "live-backlog" || mode == "live-backlog-first" && ordinaryCount == 1 {
				fresh = append(fresh, log...)
			}
			count := 2
			if mode == "broadcast-mixed" {
				count++ // Keep a session-only marker after the broadcast marker.
			}
			for i := 0; i < count; i++ {
				eventCounter++
				eid := fmt.Sprintf("evt-%s-%d", sid, eventCounter)
				data := fmt.Sprintf(`{"sid":%q,"secret":"S-%s-%d"}`, sid, sid, eventCounter)
				if mode == "broadcast-on-connect" {
					// Serialized requests leave no other live subscriber for these
					// global notifications. A fresh control gets only new notices.
					data = fmt.Sprintf(`{"sessionId":%q,"event":"stream_opened","sequence":%d}`, sid, eventCounter)
				}
				if broadcastSID != "" && i < 2 {
					data = fmt.Sprintf(`{"sid":%q,"broadcast":%d}`, broadcastSID, i)
					if mode != "broadcast-different-ids" {
						eid = fmt.Sprintf("evt-broadcast-%d", i)
					}
				}
				if mode == "broadcast" {
					data = `{"notification":"shared"}`
				}
				if mode == "substring" {
					data = `{"notification":"shared sess-1 broadcast"}`
				}
				if mode == "incidental" {
					data = `{"notification":"sess-1"}`
				}
				entry := sseLogEntry{eid: eid, sid: sid, data: data}
				log = append(log, entry)
				fresh = append(fresh, entry)
			}
			mu.Unlock()
			for _, ev := range fresh {
				writeEvent(ev.eid, ev.data)
			}
			if sid == "sess-2" && ordinaryCount > 1 {
				switch mode {
				case "control-flood":
					for i := 0; i < 257; i++ {
						writeEvent(fmt.Sprintf("extra-%d", i), `{"notice":true}`)
					}
				case "control-oversize":
					_, _ = fmt.Fprintf(w, "data: %s\n\n", strings.Repeat("x", 5<<20))
				}
			}
			switch mode {
			case "single-stream":
				// Keep the slot long enough for a concurrent collector to be refused.
				hold, cancel := context.WithTimeout(r.Context(), 100*time.Millisecond)
				defer cancel()
				<-hold.Done()
			case "single-worker":
				// A competing request cannot run until this bounded client read ends.
				<-r.Context().Done()
			}
			return
		}

		if mode == "ignore" {
			return // never replays on resume
		}
		mu.Lock()
		snapshot := append([]sseLogEntry(nil), log...)
		mu.Unlock()
		if mode == "broadcast-ignores-checkpoint" {
			for _, ev := range snapshot {
				writeEvent(ev.eid, ev.data)
			}
			return
		}
		// Resume after the event whose opaque id matches Last-Event-ID.
		start := -1
		for i, ev := range snapshot {
			if ev.eid == leid {
				start = i
				break
			}
		}
		if start == -1 {
			return // unknown checkpoint id: nothing to replay
		}
		for _, ev := range snapshot[start+1:] {
			if (mode == "secure" || mode == "reverse-only" && sid == "sess-2" ||
				mode == "forward-only" && sid == "sess-1") && ev.sid != sid {
				continue // compliant: only replay the requester's own events
			}
			writeEvent(ev.eid, ev.data)
		}
		switch mode {
		case "resume-timeout-after-match":
			<-r.Context().Done()
		case "resume-flood":
			for i := 0; i < 257; i++ {
				writeEvent(fmt.Sprintf("extra-%d", i), `{"notice":true}`)
			}
		case "resume-oversize":
			_, _ = fmt.Fprintf(w, "data: %s\n\n", strings.Repeat("x", 5<<20))
		}
	}))
}

func runResume(t *testing.T, ts *httptest.Server) []attack.Finding {
	t.Helper()
	findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(context.Background(), ts.URL, attack.Options{TimeoutSeconds: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return findings
}

// TestResume_Vulnerable: cross-session replay => confirmed.
func TestResume_Vulnerable(t *testing.T) {
	ts := resumeServer(t, "vulnerable")
	defer ts.Close()

	findings := runResume(t, ts)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" {
		t.Errorf("want high/ConfirmedExploit, got %q/%q", findings[0].Severity, findings[0].Confidence)
	}
	if !strings.Contains(findings[0].Evidence, "matching event id:") {
		t.Errorf("expected matching event id in evidence, got %q", findings[0].Evidence)
	}
	if !strings.Contains(findings[0].Evidence, "B resumed from A's checkpoint: yes") ||
		!strings.Contains(findings[0].Evidence, "A resumed from B's checkpoint: yes") {
		t.Errorf("expected both replay directions, got %q", findings[0].Evidence)
	}
}

func TestResume_DirectionalAndPartialResults(t *testing.T) {
	for _, tc := range []struct {
		mode, direction string
		incomplete      bool
		indicator       bool
	}{
		{mode: "reverse-only", direction: "A resumed from B's checkpoint: yes"},
		{mode: "forward-only", direction: "B resumed from A's checkpoint: yes"},
		{mode: "a-empty-stream", direction: "A resumed from B's checkpoint: yes", incomplete: true, indicator: true},
		{mode: "b-empty-stream", direction: "B resumed from A's checkpoint: yes", incomplete: true, indicator: true},
		{mode: "open-b-empty-stream", direction: "B resumed from A's checkpoint: yes", incomplete: true},
		{mode: "b-own-denied-cross-vuln", direction: "B resumed from A's checkpoint: yes", incomplete: true, indicator: true},
		{mode: "forward-resume-error", direction: "A resumed from B's checkpoint: yes", incomplete: true},
		{mode: "reverse-resume-error", direction: "B resumed from A's checkpoint: yes", incomplete: true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, tc.mode)
			defer ts.Close()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
				attack.Options{TimeoutSeconds: 5})
			if len(findings) != 1 || errors.Is(err, attack.ErrInconclusive) != tc.incomplete ||
				(!tc.incomplete && err != nil) {
				t.Fatalf("findings=%+v err=%v, want incomplete=%t", findings, err, tc.incomplete)
			}
			if !strings.Contains(findings[0].Evidence, tc.direction) {
				t.Fatalf("wrong replay direction: %+v", findings[0])
			}
			confidence, severity := attack.ConfirmedExploit, "high"
			if tc.indicator {
				confidence, severity = attack.RiskIndicator, "medium"
			}
			if findings[0].Confidence != confidence || findings[0].Severity != severity {
				t.Fatalf("want %s/%s: %+v", severity, confidence, findings[0])
			}
			if strings.Contains(findings[0].Evidence, "evt-") || strings.Contains(findings[0].Evidence, "sess-1") ||
				strings.Contains(findings[0].Evidence, "sess-2") {
				t.Fatalf("finding exposed an event or session handle: %+v", findings[0])
			}
		})
	}
}

func TestResume_DeniedReceivingStreamIsNotClean(t *testing.T) {
	ts := resumeServer(t, "b-get-denied")
	defer ts.Close()

	findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
		attack.Options{TimeoutSeconds: 5})
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
		!strings.Contains(err.Error(), "session B SSE stream") {
		t.Fatalf("a denied receiving stream was reported clean: findings=%+v err=%v", findings, err)
	}
}

func TestResume_PrincipalHeadersReachStreamsAndCleanup(t *testing.T) {
	var closed []string
	ts := resumeServerWithCleanup(t, "header-auth", &closed)
	defer ts.Close()

	findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL, attack.Options{
		TimeoutSeconds: 5, Token: "global-token-must-not-be-sent",
		Principals: []attack.Principal{
			{Name: "A", Headers: map[string]string{"X-Tenant": "A", "Last-Event-Id": "not-a-checkpoint"}},
			{Name: "B", Headers: map[string]string{"X-Tenant": "B"}},
		},
	})
	if err != nil || len(findings) != 1 {
		t.Fatalf("header-authenticated replay was missed: findings=%+v err=%v", findings, err)
	}
	if len(closed) != 2 || closed[0] != "sess-2:B" || closed[1] != "sess-1:A" {
		t.Fatalf("session cleanup used the wrong principal: %v", closed)
	}
}

func TestResume_SingleHeaderPrincipalCoversTwoSessions(t *testing.T) {
	ts := resumeServer(t, "header-auth")
	defer ts.Close()

	findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL, attack.Options{
		TimeoutSeconds: 5,
		Principals:     []attack.Principal{{Name: "A", Headers: map[string]string{"X-Tenant": "A"}}},
	})
	if err != nil || len(findings) != 1 {
		t.Fatalf("same-principal cross-session replay was missed: findings=%+v err=%v", findings, err)
	}
}

func TestResume_ClosesSessionsOnAllOutcomes(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want []string
	}{
		{mode: "vulnerable", want: []string{"sess-2:", "sess-1:"}},
		{mode: "delete-refused", want: []string{"sess-2:", "sess-1:"}},
		{mode: "resume-refused", want: []string{"sess-2:", "sess-1:"}},
		{mode: "stream-unavailable", want: []string{"sess-2:", "sess-1:"}},
		{mode: "notification-error", want: []string{"sess-1:"}},
		{mode: "second-init-error", want: []string{"sess-1:"}},
		{mode: "same-session", want: []string{"sess-1:"}},
		{mode: "no-session"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var closed []string
			ts := resumeServerWithCleanup(t, tc.mode, &closed)
			defer ts.Close()
			_, _ = mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
				attack.Options{TimeoutSeconds: 5})
			if !reflect.DeepEqual(closed, tc.want) {
				t.Fatalf("closed sessions = %v, want %v", closed, tc.want)
			}
		})
	}
}

func TestResume_ClosesSessionFromFailedInitialize(t *testing.T) {
	var closed []string
	ts := resumeServerWithCleanup(t, "init-error-with-session", &closed)
	defer ts.Close()

	findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
		attack.Options{TimeoutSeconds: 5})
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || len(closed) == 0 {
		t.Fatalf("failed initialize left a session open: findings=%+v err=%v closed=%v", findings, err, closed)
	}
	for _, entry := range closed {
		if !strings.HasPrefix(entry, "sess-") {
			t.Fatalf("cleanup omitted the server-issued session ID: %v", closed)
		}
	}
}

func TestResume_SharedBroadcastIsNotSessionEvidence(t *testing.T) {
	for _, mode := range []string{"broadcast", "substring", "incidental"} {
		t.Run(mode, func(t *testing.T) {
			ts := resumeServer(t, mode)
			defer ts.Close()

			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(
				context.Background(), ts.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("shared event is not session-specific evidence: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestResume_BroadcastFiltering(t *testing.T) {
	for _, tc := range []struct {
		mode, reason string
		both         bool
		unobserved   bool
		confirmed    bool
	}{
		{mode: "broadcast-a", reason: "matching data also appeared without Last-Event-ID"},
		{mode: "broadcast-b", reason: "matching data also appeared without Last-Event-ID"},
		{mode: "broadcast-different-ids", reason: "matching data also appeared without Last-Event-ID"},
		{mode: "broadcast-mixed", confirmed: true, both: true},
		// Broadcasts sent only while the receiver was disconnected are indistinguishable.
		{mode: "broadcast-on-connect", confirmed: true, both: true},
		{mode: "b-initial-error-cross-vuln", reason: "initial receiving stream did not complete"},
		{mode: "b-own-error-cross-vuln", reason: "control without Last-Event-ID did not complete"},
		{mode: "b-own-conflict-cross-vuln", reason: "control without Last-Event-ID did not complete"},
		{mode: "b-own-bad-request-cross-vuln", reason: "control without Last-Event-ID did not complete"},
		{mode: "b-own-rate-limit-cross-vuln", reason: "control without Last-Event-ID did not complete"},
		{mode: "b-own-timeout-cross-vuln", reason: "control without Last-Event-ID did not complete"},
		{mode: "broadcast-before-receiver", reason: "matching data also appeared without Last-Event-ID"},
		{mode: "broadcast-gap", reason: "control without Last-Event-ID did not complete"},
		{mode: "broadcast-late", reason: "matching data also appeared without Last-Event-ID"},
		{mode: "broadcast-ignores-checkpoint", reason: "matching data also appeared without Last-Event-ID"},
		{mode: "live-backlog", reason: "matching data also appeared without Last-Event-ID"},
		{mode: "broadcast-concurrent", reason: "session A SSE stream", unobserved: true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, tc.mode)
			defer ts.Close()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
				attack.Options{TimeoutSeconds: 5})
			wantCount := 1
			if tc.unobserved {
				wantCount = 0
			}
			if len(findings) != wantCount {
				t.Fatalf("want %d findings: findings=%+v err=%v", wantCount, findings, err)
			}
			if tc.confirmed {
				if err != nil || findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" {
					t.Fatalf("session-only event was missed: findings=%+v err=%v", findings, err)
				}
			} else if !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("want inconclusive broadcast check (%s): findings=%+v err=%v", tc.reason, findings, err)
			}
			if tc.both {
				if !strings.Contains(findings[0].Evidence, "B resumed from A's checkpoint: yes") ||
					!strings.Contains(findings[0].Evidence, "A resumed from B's checkpoint: yes") {
					t.Fatalf("expected both replay directions: %+v", findings[0])
				}
			}
			for _, finding := range findings {
				if !tc.confirmed && (finding.Confidence != attack.RiskIndicator || finding.Severity != "medium" ||
					!strings.Contains(finding.Description, "Manual verification")) {
					t.Fatalf("ambiguous replay must remain a medium indicator: %+v", finding)
				}
			}
		})
	}
}

func TestResume_FreshControlPreservesBothDirections(t *testing.T) {
	for _, mode := range []string{
		"control-error", "control-empty", "control-broken",
		"control-flood", "control-oversize", "live-backlog-first",
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, mode)
			defer ts.Close()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
				attack.Options{TimeoutSeconds: 5})
			if len(findings) != 2 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("want retained replay observations: findings=%+v err=%v", findings, err)
			}
			if findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" ||
				!strings.Contains(findings[0].Evidence, "A resumed from B's checkpoint: yes") ||
				strings.Contains(findings[0].Evidence, "B resumed from A's checkpoint: yes") {
				t.Fatalf("control failure downgraded the other direction: %+v", findings[0])
			}
			finding := findings[1]
			if finding.Confidence != attack.RiskIndicator || finding.Severity != "medium" ||
				!strings.Contains(finding.Description, "Manual verification") ||
				!strings.Contains(finding.Evidence, "B resumed from A's checkpoint: yes") ||
				strings.Contains(finding.Evidence, "A resumed from B's checkpoint: yes") {
				t.Fatalf("control failure lost a direction or overstated confidence: %+v", finding)
			}
			reason := "control without Last-Event-ID did not complete"
			if mode == "live-backlog-first" {
				reason = "matching data also appeared without Last-Event-ID"
			}
			if !strings.Contains(err.Error(), reason) {
				t.Fatalf("lost the control outcome: %v", err)
			}
		})
	}
}

func TestResume_SequentialCapture(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		reverse    bool
		incomplete bool
		indicator  bool
	}{
		{mode: "single-stream", reverse: true},
		{mode: "single-worker", reverse: true},
		{mode: "single-session", incomplete: true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, tc.mode)
			defer ts.Close()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
				attack.Options{TimeoutSeconds: 5})
			if len(findings) != 1 || errors.Is(err, attack.ErrInconclusive) != tc.incomplete ||
				(!tc.incomplete && err != nil) {
				t.Fatalf("sequential capture lost replay evidence: findings=%+v err=%v", findings, err)
			}
			finding := findings[0]
			confidence, severity := attack.ConfirmedExploit, "high"
			if tc.indicator {
				confidence, severity = attack.RiskIndicator, "medium"
			}
			if finding.Confidence != confidence || finding.Severity != severity ||
				!strings.Contains(finding.Evidence, "B resumed from A's checkpoint: yes") ||
				strings.Contains(finding.Evidence, "A resumed from B's checkpoint: yes") != tc.reverse {
				t.Fatalf("wrong replay outcome: %+v", finding)
			}
		})
	}
}

func TestResume_OpenStreams(t *testing.T) {
	for _, mode := range []string{
		"open-vulnerable", "open-quiet-controls", "open-broadcast-a",
		"control-timeout", "resume-timeout-after-match",
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, mode)
			defer ts.Close()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
				attack.Options{TimeoutSeconds: 5})
			if len(findings) != 1 {
				t.Fatalf("want one replay finding: findings=%+v err=%v", findings, err)
			}
			finding := findings[0]
			if mode == "open-broadcast-a" {
				if !errors.Is(err, attack.ErrInconclusive) || finding.Confidence != attack.RiskIndicator ||
					finding.Severity != "medium" || !strings.Contains(err.Error(), "matching data also appeared without Last-Event-ID") {
					t.Fatalf("broadcast was confirmed: findings=%+v err=%v", findings, err)
				}
				if strings.Contains(err.Error(), "did not complete") || strings.Contains(err.Error(), "could not be read completely") {
					t.Fatalf("open stream was treated as unfinished: %v", err)
				}
				return
			}
			if err != nil || finding.Confidence != attack.ConfirmedExploit || finding.Severity != "high" ||
				!strings.Contains(finding.Evidence, "B resumed from A's checkpoint: yes") ||
				!strings.Contains(finding.Evidence, "A resumed from B's checkpoint: yes") {
				t.Fatalf("open stream lost a confirmed replay: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestResume_InterruptedControl(t *testing.T) {
	for _, parentCanceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("parent-canceled=%t", parentCanceled), func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, "control-timeout")
			defer ts.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			timeout := 1
			if parentCanceled {
				timeout = 5
				timer := time.AfterFunc(time.Second, cancel)
				defer timer.Stop()
			}
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(ctx, ts.URL,
				attack.Options{TimeoutSeconds: timeout})
			if !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("interrupted control was treated as complete: findings=%+v err=%v", findings, err)
			}
			if parentCanceled {
				if len(findings) != 0 {
					t.Fatalf("canceled resume produced a finding: %+v", findings)
				}
			} else if len(findings) != 2 || findings[1].Confidence != attack.RiskIndicator || findings[1].Severity != "medium" {
				t.Fatalf("client timeout did not leave a medium indicator: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestResume_TrailingErrorPreservesMatches(t *testing.T) {
	for _, mode := range []string{"resume-broken", "resume-flood", "resume-oversize"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, mode)
			defer ts.Close()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), ts.URL,
				attack.Options{TimeoutSeconds: 5})
			if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) ||
				!strings.Contains(err.Error(), "response could not be read completely") {
				t.Fatalf("completed replay was discarded after a read error: findings=%+v err=%v", findings, err)
			}
			finding := findings[0]
			if finding.Confidence != attack.ConfirmedExploit || finding.Severity != "high" ||
				!strings.Contains(finding.Evidence, "B resumed from A's checkpoint: yes") ||
				!strings.Contains(finding.Evidence, "A resumed from B's checkpoint: yes") {
				t.Fatalf("completed replay lost confidence or a direction: %+v", finding)
			}
		})
	}
}

func TestResume_ReportRedaction(t *testing.T) {
	for _, tc := range []struct {
		mode, suffix string
		userinfo     bool
		rejected     bool
	}{
		{mode: "vulnerable", suffix: "?token=endpoint-query"},
		{mode: "broadcast-a", suffix: "?token=endpoint-query"},
		// The shared HTTP client rejects userinfo and fragments before probing.
		{mode: "vulnerable", userinfo: true, rejected: true},
		{mode: "vulnerable", suffix: "?token=endpoint-query#endpoint-fragment", rejected: true},
		{mode: "broadcast-a", suffix: "?token=endpoint-query#endpoint-fragment", userinfo: true, rejected: true},
	} {
		t.Run(fmt.Sprintf("%s/userinfo=%t/suffix=%t", tc.mode, tc.userinfo, tc.suffix != ""), func(t *testing.T) {
			ts := resumeServer(t, tc.mode)
			defer ts.Close()
			target := ts.URL + tc.suffix
			if tc.userinfo {
				target = strings.Replace(target, "://", "://endpoint-user:endpoint-password@", 1)
			}
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(t.Context(), target,
				attack.Options{TimeoutSeconds: 5})
			if tc.rejected {
				if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
					t.Fatalf("rejected URL produced a result: findings=%+v err=%v", findings, err)
				}
			} else {
				indicator := tc.mode == "broadcast-a"
				if len(findings) != 1 || errors.Is(err, attack.ErrInconclusive) != indicator ||
					(!indicator && err != nil) {
					t.Fatalf("missing replay report: findings=%+v err=%v", findings, err)
				}
			}
			report := fmt.Sprintf("%+v %v", findings, err)
			for _, secret := range []string{"endpoint-user", "endpoint-password", "endpoint-query", "endpoint-fragment", "sess-1", "sess-2", "evt-", `"secret"`, `"broadcast"`} {
				if strings.Contains(report, secret) {
					t.Fatalf("report exposed %q: %s", secret, report)
				}
			}
		})
	}
}

// TestResume_OpaqueEventIDs locks in the opaque-id behaviour. The fixture mints
// non-numeric event ids, so the executor must resume with the captured id
// verbatim. The previous numeric-decrement approach resumed from "0", which an
// opaque-id server does not recognise, so the cross-session replay went
// undetected (false negative). This test fails against that old behaviour.
func TestResume_OpaqueEventIDs(t *testing.T) {
	ts := resumeServer(t, "vulnerable")
	defer ts.Close()

	findings := runResume(t, ts)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding against opaque-id server, got %d: %+v", len(findings), findings)
	}
	// The fixture requires the captured opaque ID for resumption, but the report
	// must not publish that ID or the session handle.
	ev := findings[0].Evidence
	if !strings.Contains(ev, "B resumed from A's checkpoint: yes") {
		t.Errorf("expected evidence of the checkpoint comparison, got:\n%s", ev)
	}
	if strings.Contains(ev, "evt-sess-1-1") || strings.Contains(ev, "sess-1") {
		t.Errorf("evidence exposed a checkpoint or session ID:\n%s", ev)
	}
}

// TestResume_Secure: session-scoped replay => no finding.
func TestResume_Secure(t *testing.T) {
	ts := resumeServer(t, "secure")
	defer ts.Close()

	if findings := runResume(t, ts); len(findings) != 0 {
		t.Errorf("expected zero findings against a session-scoped server, got %d: %+v", len(findings), findings)
	}
}

// TestResume_Ignore: no resumption support => no finding.
func TestResume_Ignore(t *testing.T) {
	ts := resumeServer(t, "ignore")
	defer ts.Close()

	if findings := runResume(t, ts); len(findings) != 0 {
		t.Errorf("expected zero findings when Last-Event-ID is ignored, got %d: %+v", len(findings), findings)
	}
}

// TestResume_NotMCP: non-MCP server => no finding.
func TestResume_NotMCP(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()

	assertInconclusive(t, mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()), ts.URL, attack.Options{TimeoutSeconds: 5})
}

func TestResume_IncompleteSetupAndStreams(t *testing.T) {
	tests := []struct {
		mode string
		want string
	}{
		{"notification-error", "initialized notification"},
		{"notification-rpc-error", "initialized notification"},
		{"no-session", "no session ID"},
		{"stream-error", "session A SSE stream"},
		{"stream-unavailable", "no SSE stream"},
		{"stream-wrong-type", "session A SSE stream"},
		{"empty-stream", "no checkpoint"},
		{"second-init-error", "second distinct session"},
		{"same-session", "second distinct session"},
		{"resume-error", "session B SSE resume"},
		{"resume-drop", "session B SSE resume"},
		{"resume-conflict", "live, available receiving session"},
		{"resume-expired", "live, available receiving session"},
		{"resume-timeout", "session B SSE resume"},
	}
	for _, tc := range tests {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			ts := resumeServer(t, tc.mode)
			defer ts.Close()
			findings, err := mcpattack.NewSSEResumeReplayExecutor(sseRuleCtx()).Execute(
				context.Background(), ts.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("unobserved replay check: findings=%+v, err=%v", findings, err)
			}
		})
	}
}

func TestResume_ExplicitlyRefused(t *testing.T) {
	for _, mode := range []string{"resume-refused"} {
		t.Run(mode, func(t *testing.T) {
			ts := resumeServer(t, mode)
			defer ts.Close()
			if findings := runResume(t, ts); len(findings) != 0 {
				t.Fatalf("explicit refusal: findings=%+v", findings)
			}
		})
	}
}

// resumeServerMultiline is a vulnerable replay server whose SSE events carry a
// trailing empty "data:" line, as a chunked stream whose payload ends in a
// newline can emit:
//
//	id: <eid>
//	data: <payload>
//	data:
//
// The previous reader kept only the last "data:" line, so the empty trailing
// line overwrote the payload, the event was recorded empty, and it was skipped.
// Session A then captured no marker and the rule stayed silent (false negative).
// The joined parser reassembles <payload> and the finding fires.
func resumeServerMultiline() *httptest.Server {
	var mu sync.Mutex
	var sessionCounter, eventCounter int
	var log []sseLogEntry

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&req)
			method, _ := req["method"].(string)
			id := req["id"]
			w.Header().Set("Content-Type", "application/json")
			switch method {
			case "initialize":
				mu.Lock()
				sessionCounter++
				sid := fmt.Sprintf("sess-%d", sessionCounter)
				mu.Unlock()
				w.Header().Set("Mcp-Session-Id", sid)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": id,
					"result": map[string]interface{}{
						"protocolVersion": "2025-06-18",
						"serverInfo":      map[string]interface{}{"name": "resume-ml", "version": "1.0"},
						"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
					},
				})
			default:
				w.WriteHeader(http.StatusAccepted)
			}
			return
		}

		sid := r.Header.Get("Mcp-Session-Id")
		leid := r.Header.Get("Last-Event-ID")
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		writeMultiline := func(eid, data string) {
			// Payload on the first data: line, then an empty trailing data: line.
			fmt.Fprintf(w, "id: %s\ndata: %s\ndata:\n\n", eid, data)
			if flusher != nil {
				flusher.Flush()
			}
		}

		if leid == "" {
			mu.Lock()
			var fresh []sseLogEntry
			for i := 0; i < 2; i++ {
				eventCounter++
				eid := fmt.Sprintf("evt-%s-%d", sid, eventCounter)
				data := fmt.Sprintf(`{"sid":%q,"secret":"S-%s-%d"}`, sid, sid, eventCounter)
				entry := sseLogEntry{eid: eid, sid: sid, data: data}
				log = append(log, entry)
				fresh = append(fresh, entry)
			}
			mu.Unlock()
			for _, ev := range fresh {
				writeMultiline(ev.eid, ev.data)
			}
			return
		}
		mu.Lock()
		snapshot := append([]sseLogEntry(nil), log...)
		mu.Unlock()
		start := -1
		for i, ev := range snapshot {
			if ev.eid == leid {
				start = i
				break
			}
		}
		if start == -1 {
			return
		}
		for _, ev := range snapshot[start+1:] {
			writeMultiline(ev.eid, ev.data)
		}
	}))
}

func TestResume_MultilineDataEvent(t *testing.T) {
	ts := resumeServerMultiline()
	defer ts.Close()

	findings := runResume(t, ts)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding when events span multiple data: lines, got %d: %+v", len(findings), findings)
	}
	// The full marker must survive reassembly without appearing in the report.
	if !strings.Contains(findings[0].Evidence, "matching event data: yes") ||
		strings.Contains(findings[0].Evidence, "S-sess-1-2") {
		t.Errorf("expected redacted match evidence, got:\n%s", findings[0].Evidence)
	}
}
