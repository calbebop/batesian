package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcpattack "github.com/calbebop/batesian/internal/attack/mcp"
)

// sessionCredServer models how a server decides whether a tools/list call is
// authorized. mode picks the posture:
//
//	"session-authenticates": only an ISSUED session id is accepted   => the finding
//	"token-required":        every call needs the credential         => secure
//	"no-auth":               nothing is ever checked                 => suppressed
//	"session-presence-auth": ANY session id works without a token    => suppressed by
//	                         the never-issued control, because the issued id was not
//	                         what mattered
//	"sessionless-open":      no session at all works, unknown ids are refused =>
//	                         suppressed by the no-session control, because the call
//	                         did not need a session either
//	"no-auth-session-required": no authorization, but a session id is mandatory =>
//	                         suppressed by the anonymous-handshake control. This is
//	                         the official C# SDK's stateful sample.
//	"open-init-session-auth": initialize is UNGATED, and a session opened by a
//	                         credentialed caller then authorizes calls  => the
//	                         finding. An open handshake is not the same thing as no
//	                         authorization, and treating it as such suppressed this.
//	"open-init-no-anon-session": initialize is ungated but only a credentialed caller
//	                         is issued a session => suppressed, because with no
//	                         anonymous session to compare against a refusal cannot be
//	                         attributed to the missing credential.
//	"stateless":             no session id is ever issued            => not applicable
type sessionCredStats struct {
	initializedAuthed atomic.Int32
	initializedAnon   atomic.Int32
	closedAuthed      atomic.Int32
	closedAnon        atomic.Int32
}

func sessionCredServer(t *testing.T, mode string, stats ...*sessionCredStats) *httptest.Server {
	t.Helper()
	const validToken = "operator-token"
	// An optional response variant changes only the named handshake or call.
	mode, response, _ := strings.Cut(mode, ":")
	version := "2025-06-18"
	if response == "authed-init-empty" || response == "anon-init-empty" {
		version = "2025-11-25" // no negotiated version: use the offered revision
	}
	strict := strings.HasSuffix(mode, "-strict")
	mode = strings.TrimSuffix(mode, "-strict")
	rejectAnonNotification := strings.HasSuffix(mode, "-anon-notification-error")
	mode = strings.TrimSuffix(mode, "-anon-notification-error")
	rejectNotification := strings.HasSuffix(mode, "-notification-error")
	mode = strings.TrimSuffix(mode, "-notification-error")
	issued := map[string]bool{}
	initialized := map[string]bool{}
	// Which sessions were opened by a credentialed caller. Distinct from issued:
	// the postures where the handshake is ungated mint sessions for both callers,
	// and the whole question is whether the two are then treated alike.
	bornAuthed := map[string]bool{}
	minted := 0

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		method, _ := req["method"].(string)
		id := req["id"]
		sid := r.Header.Get("Mcp-Session-Id")
		authed := r.Header.Get("Authorization") == "Bearer "+validToken
		if r.Method == http.MethodDelete {
			if !issued[sid] || bornAuthed[sid] && !authed {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if len(stats) > 0 {
				if authed {
					stats[0].closedAuthed.Add(1)
				} else {
					stats[0].closedAnon.Add(1)
				}
			}
			delete(issued, sid)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		result := func(v interface{}) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": v})
		}
		refuse := func() {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id,
				"error": map[string]interface{}{"code": -32001, "message": "Unauthorized"}})
		}

		switch method {
		case "initialize":
			switch mode {
			case "no-auth", "no-auth-session-required", "open-init-session-auth",
				"open-init-no-anon-session", "open-init-header-refuses":
				// Handshake is ungated in these postures.
			default:
				if !authed {
					refuse()
					return
				}
			}
			issueSession := mode != "stateless" &&
				(mode != "open-init-no-anon-session" || authed)
			if issueSession {
				minted++
				s := fmt.Sprintf("sess-%s-%d", mode, minted)
				issued[s] = true
				bornAuthed[s] = authed
				w.Header().Set("Mcp-Session-Id", s)
			}
			if response == "authed-init-empty" && authed || response == "anon-init-empty" && !authed {
				result(map[string]interface{}{})
				return
			}
			initResult := map[string]interface{}{
				"protocolVersion": version,
				"serverInfo":      map[string]interface{}{"name": "sc", "version": "1"},
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			}
			switch response {
			case "init-empty-version":
				initResult["serverInfo"].(map[string]interface{})["version"] = ""
			case "init-empty-name":
				initResult["serverInfo"].(map[string]interface{})["name"] = ""
			case "init-no-server-info":
				delete(initResult, "serverInfo")
			}
			result(initResult)
		case "notifications/initialized":
			if got := r.Header.Get("Mcp-Protocol-Version"); got != version {
				t.Errorf("initialized version = %q, want %s", got, version)
			}
			if rejectNotification || rejectAnonNotification && !authed {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if strict && !issued[sid] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			initialized[sid] = true
			if len(stats) > 0 {
				if authed {
					stats[0].initializedAuthed.Add(1)
				} else {
					stats[0].initializedAnon.Add(1)
				}
			}
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if r.Header.Get("Mcp-Protocol-Version") != version {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if strict && !issued[sid] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if strict && !initialized[sid] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			if response == "authed-list-503" && authed {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			control, shape, _ := strings.Cut(response, "-")
			if control == "nosession" && sid == "" || control == "neverissued" && strings.HasPrefix(sid, "batesian-never-issued-") ||
				control == "anonymous" && issued[sid] && !bornAuthed[sid] {
				switch shape {
				case "null":
					result(nil)
				case "empty-result":
					result(map[string]interface{}{})
				case "429", "503", "internal-error", "temporary-error", "auth-error", "auth-internal-error", "auth-outage", "auth-outage-400":
					code := -32000
					message := "temporary-control-failure-private"
					switch shape {
					case "429":
						w.WriteHeader(http.StatusTooManyRequests)
					case "503":
						w.WriteHeader(http.StatusServiceUnavailable)
					case "internal-error":
						code = -32603
					case "auth-error":
						message = "Unauthorized"
					case "auth-internal-error":
						code = -32603
						message = "Unauthorized"
					case "auth-outage", "auth-outage-400":
						message = "Authorization service unavailable"
						if shape == "auth-outage-400" {
							w.WriteHeader(http.StatusBadRequest)
						}
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id,
						"error": map[string]interface{}{"code": code, "message": message}})
				default:
					t.Errorf("unknown response shape %q", shape)
				}
				return
			}
			ok := false
			switch mode {
			case "no-auth":
				ok = true
			case "no-auth-session-required":
				// The official C# SDK's stateful sample. No authorization anywhere, but
				// every non-initialize request must carry a session id the server issued.
				ok = issued[sid]
			case "session-presence-auth":
				// Presence of any session id is treated as authorization, so the
				// issued id is not what decided it. Isolates the never-issued control.
				ok = authed || sid != ""
			case "sessionless-open":
				// A call with no session is allowed; an unknown session id is refused
				// per the transport spec. Isolates the no-session control, and without
				// it step 5 would report a finding the session id did not cause.
				ok = authed || sid == "" || issued[sid]
			case "session-authenticates":
				ok = authed || issued[sid]
			case "open-init-session-auth", "open-init-no-anon-session":
				// The handshake is open, but the session remembers who opened it and
				// that memory is what authorizes the call.
				ok = authed || bornAuthed[sid]
			case "open-init-header-refuses":
				// The auth middleware rejects any request whose Authorization
				// header carries a token it does not recognize, even when the
				// session is valid. A request with no header but a valid session
				// is accepted. This models a server where the operator's stale
				// token makes the credentialed call fail while the session-only
				// path (the vulnerability) would succeed.
				if r.Header.Get("Authorization") != "" && !authed {
					refuse()
					return
				}
				ok = authed || issued[sid]
			default: // token-required, stateless
				ok = authed
			}
			if !ok {
				refuse()
				return
			}
			if !authed && issued[sid] {
				switch response {
				case "stripped-null":
					result(nil)
					return
				case "stripped-empty-result":
					result(map[string]interface{}{})
					return
				case "stripped-empty-tools":
					result(map[string]interface{}{"tools": []interface{}{}})
					return
				}
			}
			result(map[string]interface{}{"tools": []interface{}{map[string]interface{}{"name": "echo"}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id,
				"error": map[string]interface{}{"code": -32601, "message": "Method not found"}})
		}
	}))
}

func runSessionCred(t *testing.T, srv *httptest.Server) ([]attack.Finding, error) {
	t.Helper()
	exec := mcpattack.NewSessionAsCredentialExecutor(attack.RuleContext{ID: "mcp-session-as-credential-001"})
	return exec.Execute(context.Background(), srv.URL, attack.Options{
		TimeoutSeconds: 5, Token: "operator-token",
	})
}

func TestSessionAsCredential_ResultShape(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		reason string
	}{
		{"session-authenticates:stripped-null", "credential-stripped call"},
		{"session-authenticates:stripped-empty-result", "credential-stripped call"},
		{"session-authenticates:stripped-empty-tools", "credentialed listing or first page"},
		{"session-authenticates:nosession-auth-error", ""},
		{"session-authenticates:neverissued-auth-error", ""},
		{"open-init-session-auth:anonymous-null", "anonymous-session control"},
		{"open-init-session-auth:anonymous-empty-result", "anonymous-session control"},
		{"open-init-session-auth:anonymous-auth-error", ""},
		{"open-init-session-auth:anonymous-auth-internal-error", ""},
		{"open-init-session-auth:anonymous-internal-error", "anonymous-session control"},
		{"open-init-session-auth:anonymous-auth-outage", "anonymous-session control"},
		{"open-init-session-auth:anonymous-auth-outage-400", "anonymous-session control"},
		{"session-authenticates:nosession-null", "no-session no-credential control"},
		{"session-authenticates:nosession-empty-result", "no-session no-credential control"},
		{"session-authenticates:neverissued-null", "never-issued session-id control"},
		{"session-authenticates:neverissued-empty-result", "never-issued session-id control"},
		{"token-required:neverissued-null", "clean"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			srv := sessionCredServer(t, tc.mode)
			defer srv.Close()

			findings, err := runSessionCred(t, srv)
			if tc.reason == "" {
				if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
					t.Fatalf("completed comparison must confirm: findings=%+v err=%v", findings, err)
				}
			} else if tc.reason == "clean" {
				if err != nil || len(findings) != 0 {
					t.Fatalf("denied replay must be clean: findings=%+v err=%v", findings, err)
				}
			} else if tc.mode == "session-authenticates:stripped-empty-tools" ||
				strings.HasPrefix(tc.mode, "session-authenticates:neverissued-") {
				assertSessionRisk(t, findings, err, tc.reason)
			} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("incomplete result must be inconclusive: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func assertSessionRisk(t *testing.T, findings []attack.Finding, err error, reason string) {
	t.Helper()
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("want risk and incomplete %s: findings=%+v err=%v", reason, findings, err)
	}
	for _, finding := range findings {
		if finding.Severity != "medium" || finding.Confidence != attack.RiskIndicator ||
			!strings.Contains(finding.Description, "Manually verify") || !strings.Contains(finding.Evidence, reason) {
			t.Fatalf("want medium risk with observation and manual verification: %+v", finding)
		}
	}
	reported, marshalErr := json.Marshal(findings)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	for _, secret := range []string{"operator-token", "victim-token", "sess-", "batesian-fixed-", "batesian-never-issued-", "temporary-control-failure-private"} {
		if strings.Contains(string(reported)+err.Error(), secret) {
			t.Errorf("report exposed %q", secret)
		}
	}
}

func TestSessionAsCredential_HandshakeMetadataDoesNotHideAccess(t *testing.T) {
	for _, mode := range []string{
		"session-authenticates:authed-init-empty",
		"open-init-session-auth:anon-init-empty",
		"session-authenticates:init-empty-version",
		"session-authenticates:init-empty-name",
		"session-authenticates:init-no-server-info",
	} {
		t.Run(mode, func(t *testing.T) {
			vulnerable := sessionCredServer(t, mode)
			defer vulnerable.Close()
			clean := sessionCredServer(t, "token-required")
			defer clean.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/mcp" {
					vulnerable.Config.Handler.ServeHTTP(w, r)
				} else {
					clean.Config.Handler.ServeHTTP(w, r)
				}
			}))
			defer srv.Close()

			findings, err := runSessionCred(t, srv)
			if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit ||
				findings[0].Severity != "high" || findings[0].TargetURL != srv.URL+"/mcp" {
				t.Fatalf("session access must not depend on implementation metadata: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestSessionAsCredential_TransientControlsAreInconclusive(t *testing.T) {
	for _, tc := range []struct {
		control string
		reason  string
	}{
		{"nosession", "no-session no-credential control"},
		{"neverissued", "never-issued session-id control"},
	} {
		for _, shape := range []string{"429", "503", "internal-error", "temporary-error"} {
			t.Run(tc.control+"/"+shape, func(t *testing.T) {
				srv := sessionCredServer(t, "session-authenticates:"+tc.control+"-"+shape)
				defer srv.Close()
				findings, err := runSessionCred(t, srv)
				if tc.control == "neverissued" || shape == "temporary-error" {
					assertSessionRisk(t, findings, err, tc.reason)
				} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("unfinished control without suspicious behavior: findings=%+v err=%v", findings, err)
				}
			})
		}
	}
}

// The finding: a request carrying no credential is answered because it presents a
// session id the server issued, while the same request with a never-issued id is
// refused. The session id alone authorized the call.
func TestSessionAsCredential_Vulnerable(t *testing.T) {
	srv := sessionCredServer(t, "session-authenticates")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Severity != "high" || f.Confidence != attack.ConfirmedExploit {
		t.Errorf("want high/ConfirmedExploit, got %s/%s", f.Severity, f.Confidence)
	}
	// The evidence has to show both controls, or the claim is not supported.
	for _, want := range []string{
		"with no session and no credential: refused",
		"never-issued session id",
		"NO credential: answered",
	} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence missing %q; got:\n%s", want, f.Evidence)
		}
	}
	if strings.Contains(f.Evidence, "sess-session-authenticates-1") ||
		strings.Contains(f.Evidence, "batesian-never-issued-") {
		t.Errorf("evidence exposed a session probe ID: %s", f.Evidence)
	}
}

func TestSessionAsCredential_CompletesAndClosesStatefulSessions(t *testing.T) {
	for _, tc := range []struct {
		mode     string
		findings int
		anon     int32
	}{
		{mode: "session-authenticates-strict", findings: 1},
		{mode: "open-init-session-auth-strict", findings: 1, anon: 1},
		{mode: "no-auth-session-required-strict", anon: 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			stats := &sessionCredStats{}
			srv := sessionCredServer(t, tc.mode, stats)
			defer srv.Close()

			findings, err := runSessionCred(t, srv)
			if err != nil || len(findings) != tc.findings {
				t.Fatalf("want %d findings after complete handshakes, got findings=%+v err=%v", tc.findings, findings, err)
			}
			if stats.initializedAuthed.Load() != 1 || stats.closedAuthed.Load() != 1 ||
				stats.initializedAnon.Load() != tc.anon || stats.closedAnon.Load() != tc.anon {
				t.Fatalf("session lifecycle mismatch: initialized=%d/%d closed=%d/%d",
					stats.initializedAuthed.Load(), stats.initializedAnon.Load(),
					stats.closedAuthed.Load(), stats.closedAnon.Load())
			}
		})
	}
}

func TestSessionAsCredential_FailedNotificationIsInconclusive(t *testing.T) {
	for _, tc := range []struct {
		mode          string
		anonMustClose bool
	}{
		{mode: "session-authenticates-notification-error"},
		{mode: "open-init-session-auth-anon-notification-error", anonMustClose: true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			stats := &sessionCredStats{}
			srv := sessionCredServer(t, tc.mode, stats)
			defer srv.Close()

			findings, err := runSessionCred(t, srv)
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
				!strings.Contains(err.Error(), "initialized notification") || stats.closedAuthed.Load() == 0 ||
				tc.anonMustClose && stats.closedAnon.Load() == 0 {
				t.Fatalf("want incomplete handshake and session cleanup, got findings=%+v err=%v closes=%d/%d",
					findings, err, stats.closedAuthed.Load(), stats.closedAnon.Load())
			}
		})
	}
}

// Every call needs the credential. The session id carries no authority.
func TestSessionAsCredential_TokenRequiredIsSecure(t *testing.T) {
	srv := sessionCredServer(t, "token-required")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("a server that checks the credential on every call is secure, got %d findings", len(findings))
	}
}

// A server with no authorization anywhere is mcp-tools-unauth-001's finding. The
// MUST NOT binds only on servers that implement authorization, so this rule must
// not claim it.
func TestSessionAsCredential_NoAuthIsSuppressed(t *testing.T) {
	srv := sessionCredServer(t, "no-auth")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("no authorization anywhere is a different rule's finding, got %d", len(findings))
	}
}

// A server that accepts ANY session id is not authenticating by the identity of the
// session, it is treating presence of the header as authorization. Step 5 would
// succeed there too, so without the never-issued control the rule would claim the
// issued session id was what authorized the call when any string would have done.
func TestSessionAsCredential_AnySessionIDIsSuppressed(t *testing.T) {
	srv := sessionCredServer(t, "session-presence-auth")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("a server that ignores session ids must not be reported, got %d", len(findings))
	}
}

// No session id means nothing to misuse. 2026-07-28 removed protocol-level
// sessions, so this is also how the rule behaves on that revision.
func TestSessionAsCredential_StatelessIsNotApplicable(t *testing.T) {
	srv := sessionCredServer(t, "stateless")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("a stateless server has no session id to misuse, got %d", len(findings))
	}
}

// Without a credential the rule cannot establish a session to strip one from, so
// it has nothing to compare and must say so rather than report clean.
func TestSessionAsCredential_NoCredentialIsInconclusive(t *testing.T) {
	srv := sessionCredServer(t, "session-authenticates")
	defer srv.Close()

	exec := mcpattack.NewSessionAsCredentialExecutor(attack.RuleContext{ID: "mcp-session-as-credential-001"})
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{TimeoutSeconds: 5})
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want ErrInconclusive without a credential, got %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings, got %d", len(findings))
	}
}

// A server that allows a call with no session at all, while refusing session ids it
// never issued, is simply open on that surface. Without the no-session control the
// never-issued probe would be refused, step 5 would be answered, and the rule would
// report a finding the session id did not cause.
func TestSessionAsCredential_SessionlessOpenIsSuppressed(t *testing.T) {
	srv := sessionCredServer(t, "sessionless-open")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("the call did not need a session, so the session id authorized nothing; got %d findings",
			len(findings))
	}
}

// The false positive this rule shipped with in development, caught against the
// official MCP C# SDK's stateful sample rather than in a unit test.
//
// That server has no authorization at all, and requires a session id on every
// non-initialize request. So a call with no session is refused, and a call with a
// never-issued session is refused, both for SESSION reasons rather than credential
// reasons. Those controls cannot tell the two apart, every one of them passed, and
// the final probe succeeded because nothing is ever authenticated. Establishing
// that the server implements authorization at all, by attempting an ANONYMOUS
// handshake, is what separates the two.
func TestSessionAsCredential_NoAuthButSessionRequiredIsSuppressed(t *testing.T) {
	srv := sessionCredServer(t, "no-auth-session-required")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("this server authenticates nothing, so the session id authorized nothing; "+
			"got %d finding(s)", len(findings))
	}
}

// An ungated handshake is not the same thing as no authorization. This server
// lets anyone call initialize, but a session opened by a credentialed caller is
// what authorizes the calls that follow, which is precisely the failure the rule
// tests for. Reading "initialize answered anonymously" as "implements no
// authorization" suppressed it.
//
// The oracle here is stronger than the never-issued-id control: both session ids
// were minted by this server, and the only difference between them is whether a
// credential was presented when they were opened.
func TestSessionAsCredential_OpenHandshakeStillFires(t *testing.T) {
	srv := sessionCredServer(t, "open-init-session-auth")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "ANONYMOUS handshake") {
		t.Errorf("evidence should name the anonymous session it was compared against; got:\n%s",
			findings[0].Evidence)
	}
}

func TestSessionAsCredential_NoAnonymousSessionIsInconclusive(t *testing.T) {
	srv := sessionCredServer(t, "open-init-no-anon-session")
	defer srv.Close()

	findings, err := runSessionCred(t, srv)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
		!strings.Contains(err.Error(), "anonymous handshake") {
		t.Fatalf("missing anonymous control must be inconclusive: findings=%+v err=%v", findings, err)
	}
}

func TestSessionAsCredential_IncompleteCandidateIsNotMaskedByLaterResult(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		reason string
		risk   int
	}{
		{"open-init-no-anon-session", "anonymous handshake", 0},
		{"session-authenticates:authed-list-503", "credentialled call", 0},
		{"session-authenticates:nosession-null", "no-session no-credential control", 0},
		{"session-authenticates:neverissued-empty-result", "never-issued session-id control", 1},
	} {
		for _, laterMode := range []string{"token-required", "token-required:neverissued-503", "session-authenticates"} {
			t.Run(tc.mode+"/"+laterMode, func(t *testing.T) {
				incomplete := sessionCredServer(t, tc.mode)
				defer incomplete.Close()
				later := sessionCredServer(t, laterMode)
				defer later.Close()

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/mcp":
						incomplete.Config.Handler.ServeHTTP(w, r)
					case "/":
						later.Config.Handler.ServeHTTP(w, r)
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				findings, err := runSessionCred(t, srv)
				want := tc.risk
				if laterMode == "session-authenticates" {
					want++
				}
				if len(findings) != want || !errors.Is(err, attack.ErrInconclusive) ||
					!strings.Contains(err.Error(), tc.reason) || !strings.Contains(err.Error(), srv.URL+"/mcp") {
					t.Fatalf("later result must not hide the /mcp failure: findings=%+v err=%v", findings, err)
				}
				if tc.risk > 0 {
					assertSessionRisk(t, findings[:tc.risk], err, tc.reason)
					if findings[0].TargetURL != srv.URL+"/mcp" {
						t.Fatalf("risk must name the incomplete endpoint: %+v", findings[0])
					}
				}
				if laterMode == "session-authenticates" {
					confirmed := findings[len(findings)-1]
					if confirmed.Confidence != attack.ConfirmedExploit || confirmed.Severity != "high" || confirmed.TargetURL != srv.URL+"/" {
						t.Fatalf("later confirmed finding was lost: %+v", confirmed)
					}
				}
			})
		}
	}
}

// TestSessionAsCredential_RefusedCredentialNotClean: the operator's token is
// rejected on the credentialed tools/list (stale, wrong scope). The rule used
// to report clean, claiming the server was tested when the premise (the
// credential works) was never established. It must report not-tested instead.
func TestSessionAsCredential_RefusedCredentialNotClean(t *testing.T) {
	srv := sessionCredServer(t, "open-init-header-refuses")
	defer srv.Close()

	exec := mcpattack.NewSessionAsCredentialExecutor(attack.RuleContext{ID: "mcp-session-as-credential-001"})
	_, err := exec.Execute(context.Background(), srv.URL, attack.Options{
		TimeoutSeconds: 5, Token: "stale-token",
	})
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("a refused credentialed call must report not-tested, not clean; "+
			"want ErrInconclusive, got %v", err)
	}
}

// sessionReplyServer changes one response while keeping the existing server flow.
func sessionReplyServer(t *testing.T, base *httptest.Server, reply func(http.ResponseWriter, *http.Request, map[string]interface{}) bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var req map[string]interface{}
		_ = json.Unmarshal(raw, &req)
		if !reply(w, r, req) {
			base.Config.Handler.ServeHTTP(w, r)
		}
	}))
}

func writeSessionError(w http.ResponseWriter, status, code int, id interface{}, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]interface{}{"code": code, "message": message},
	})
}

func TestSessionAsCredential_MissingSessionRefusals(t *testing.T) {
	for _, status := range []int{200, 400, 422} {
		for _, message := range []string{
			"Mcp-Session-Id header is required",
			"Missing session ID",
			"Missing Mcp-Session-Id header",
			"method \"tools/list\" is invalid during session initialization",
			"Session ID required",
			"Session ID is required",
			"Mcp-Session-Id header is missing",
			"Session does not exist",
			"A new session can only be created by an initialize request",
		} {
			t.Run(fmt.Sprintf("%d/%s", status, message), func(t *testing.T) {
				base := sessionCredServer(t, "session-authenticates")
				defer base.Close()
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					if req["method"] != "tools/list" || r.Header.Get("Mcp-Session-Id") != "" {
						return false
					}
					writeSessionError(w, status, -32000, req["id"], message)
					return true
				})
				defer srv.Close()
				findings, err := runSessionCred(t, srv)
				if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
					t.Fatalf("missing-session refusal must complete control: findings=%+v err=%v", findings, err)
				}
			})
		}
	}
}

// Auth wording has the same meaning at every step of these two session rules.
var sessionAuthRefusalCases = []struct {
	message string
	refused bool
}{
	{"Unauthorized", true},
	{"Unauthenticated", true},
	{"Not authorized", true},
	{"Not authenticated", true},
	{"Authentication required", true},
	{"Authorization required", true},
	{"Login required", true},
	{"Forbidden", true},
	{"Permission denied", true},
	{"Access denied", true},
	{"Invalid token", true},
	{"Invalid credentials", true},
	{"Invalid API key", true},
	{"Missing token", true},
	{"Missing credentials", true},
	{"Missing authorization header", true},
	{"Authentication failed", true},
	{"Authorization failed", true},
	{"Token required", true},
	{"A credential is required", true},
	{"API keys are required", true},
	{"Unauthorized: missing bearer token", true},
	{"Authentication error: this service requires a token", true},
	{"Authorization failed: system access requires a token", true},
	{"This endpoint requires credentials", true},
	{"This endpoint requires an API key", true},
	{"Authorization server error", false},
	{"Authorization server returned 503", false},
	{"Authorization backend connection refused", false},
	{"Authentication failed: connection refused", false},
	{"Rate limit exceeded. Authenticate for a higher limit", false},
	{"Token expired", false},
	{"Authorization", false},
	{"Authentication error", false},
	{"Token validation failed", false},
	{"Authentication failed: service unavailable", false},
	{"Authorization failed: server error", false},
	{"Authentication failed: backend failure", false},
	{"Authentication failed: system failed", false},
	{"Authentication failed: provider error", false},
	{"Authentication failed: timed out", false},
	{"Unauthorized: HTTP 503", false},
	{"Permission denied: rate limit exceeded", false},
}

func TestSessionRules_SDKRefusalControls(t *testing.T) {
	type refusalCase struct {
		name        string
		status      int
		contentType string
		body        string
		refused     bool
	}
	cases := []refusalCase{
		{"python-missing", 400, "application/json", `{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Bad Request: Missing session ID"}}`, true},
		{"python-unknown", 400, "text/plain; charset=utf-8", "Bad Request: No valid session ID provided", true},
		{"typescript-uninitialized", 400, "application/json", `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: Server not initialized"}}`, true},
		{"typescript-header", 400, "application/json", `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: Mcp-Session-Id header is required"}}`, true},
		{"other-id", 400, "application/json", `{"jsonrpc":"2.0","id":"other-error","error":{"code":-32600,"message":"Bad Request: Missing session ID"}}`, false},
		{"backend-error", 400, "application/json", `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"tool registry not initialized"}}`, false},
		{"auth-outage-200", 200, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Authorization service unavailable"}}`, false},
		{"auth-outage-400", 400, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Authorization service unavailable"}}`, false},
		{"session-timed-out", 200, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Session not found or timed out"}}`, true},
		{"invalid-session-timed-out", 400, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Invalid session: session timed out"}}`, true},
		{"auth-system-failed", 200, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Authorization system failed"}}`, false},
		{"auth-service-error", 400, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Authentication service error"}}`, false},
		{"auth-provider-failure", 200, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"auth provider failure"}}`, false},
		{"token-expired", 200, "application/json", `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Token expired"}}`, false},
		{"uninitialized-200", 200, "application/json", `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: Server not initialized"}}`, false},
		{"uninitialized-internal", 400, "application/json", `{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Bad Request: Server not initialized"}}`, false},
		{"plain-422", 422, "text/plain", "Bad Request: No valid session ID provided\n", true},
		{"plain-200", 200, "text/plain", "Bad Request: No valid session ID provided", false},
		{"plain-timeout", 408, "text/plain", "Bad Request: No valid session ID provided", false},
		{"plain-rate-limit", 429, "text/plain", "Bad Request: No valid session ID provided", false},
		{"plain-server-error", 503, "text/plain", "Bad Request: No valid session ID provided", false},
		{"plain-backend", 400, "text/plain", "tool registry not initialized", false},
		{"plain-long", 400, "text/plain", "Bad Request: No valid session ID provided" + strings.Repeat(" ", 512), false},
		{"html", 400, "text/html", "<p>Bad Request: No valid session ID provided</p>", false},
		{"json-as-text", 400, "text/plain", `{"jsonrpc":"2.0","id":"other-error","error":{"code":-32600,"message":"Bad Request: Missing session ID"}}`, false},
	}
	for _, auth := range sessionAuthRefusalCases {
		if !auth.refused {
			continue
		}
		for _, status := range []int{200, 400} {
			cases = append(cases, refusalCase{
				name: fmt.Sprintf("%d/%s", status, auth.message), status: status, contentType: "application/json",
				body: fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":%q}}`, auth.message), refused: true,
			})
		}
	}
	for _, tc := range cases {
		for _, control := range []string{"nosession", "neverissued", "fixation"} {
			t.Run(control+"/"+tc.name, func(t *testing.T) {
				var base *httptest.Server
				if control == "fixation" {
					base = fixationServer(t, "fixable")
				} else {
					base = sessionCredServer(t, "session-authenticates")
				}
				defer base.Close()
				chosen := ""
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					sid := r.Header.Get("Mcp-Session-Id")
					if req["method"] == "initialize" && sid != "" {
						chosen = sid
					}
					if req["method"] != "tools/list" {
						return false
					}
					switch control {
					case "nosession":
						if sid != "" {
							return false
						}
					case "neverissued":
						if !strings.HasPrefix(sid, "batesian-never-issued-") {
							return false
						}
					case "fixation":
						if sid == chosen {
							return false
						}
					}
					w.Header().Set("Content-Type", tc.contentType)
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
					return true
				})
				defer srv.Close()
				var findings []attack.Finding
				var err error
				reason := "never-issued session-id control"
				if control == "fixation" {
					bb := attack.NewBlackboard()
					defer bb.Close()
					findings, err = mcpattack.NewSessionFixationExecutor(sfRuleCtx()).
						ExecuteChained(context.Background(), srv.URL, testOpts(), bb)
					reason = "never-initialized control"
					if _, ok := bb.First(attack.ArtifactSession); ok != tc.refused {
						t.Fatalf("session publication = %v, want %v", ok, tc.refused)
					}
				} else {
					findings, err = runSessionCred(t, srv)
				}
				if tc.refused {
					if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
						t.Fatalf("SDK refusal must complete control: findings=%+v err=%v", findings, err)
					}
				} else if control == "nosession" {
					switch tc.name {
					case "other-id", "backend-error", "plain-backend", "plain-long", "html", "json-as-text", "token-expired":
						assertSessionRisk(t, findings, err, "no-session no-credential control")
					default:
						if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
							t.Fatalf("failed check must stay incomplete: findings=%+v err=%v", findings, err)
						}
					}
				} else {
					assertSessionRisk(t, findings, err, reason)
				}
			})
		}
	}
}

func TestSessionAsCredential_ControlAuthStatuses(t *testing.T) {
	statuses := []int{http.StatusOK}
	for status := 400; status < 500; status++ {
		statuses = append(statuses, status)
	}
	for _, control := range []string{"nosession", "neverissued"} {
		for _, status := range statuses {
			t.Run(fmt.Sprintf("%s/%d", control, status), func(t *testing.T) {
				base := sessionCredServer(t, "session-authenticates")
				defer base.Close()
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					sid := r.Header.Get("Mcp-Session-Id")
					if req["method"] != "tools/list" ||
						(control != "nosession" || sid != "") && (control != "neverissued" || !strings.HasPrefix(sid, "batesian-never-issued-")) {
						return false
					}
					writeSessionError(w, status, -32603, req["id"], "Permission denied")
					return true
				})
				defer srv.Close()
				findings, err := runSessionCred(t, srv)
				if status != 408 && status != 429 {
					if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
						t.Fatalf("auth refusal must complete control: findings=%+v err=%v", findings, err)
					}
				} else if control == "neverissued" {
					assertSessionRisk(t, findings, err, "never-issued session-id control")
				} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
					t.Fatalf("transient status must remain incomplete: findings=%+v err=%v", findings, err)
				}
			})
		}
	}
}

func TestSessionAsCredential_ControlStatusPrecedence(t *testing.T) {
	for _, control := range []string{"nosession", "neverissued"} {
		for _, status := range []int{401, 403, 404} {
			t.Run(fmt.Sprintf("%s/%d", control, status), func(t *testing.T) {
				base := sessionCredServer(t, "session-authenticates")
				defer base.Close()
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					sid := r.Header.Get("Mcp-Session-Id")
					if req["method"] != "tools/list" ||
						(control != "nosession" || sid != "") && (control != "neverissued" || !strings.HasPrefix(sid, "batesian-never-issued-")) {
						return false
					}
					writeSessionError(w, status, -32603, 99, "temporary-control-failure-private")
					return true
				})
				defer srv.Close()
				findings, err := runSessionCred(t, srv)
				if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
					t.Fatalf("status refusal must win: findings=%+v err=%v", findings, err)
				}
			})
		}
	}
}

func TestSessionAsCredential_ControlErrorBoundaries(t *testing.T) {
	for _, control := range []string{"nosession", "neverissued"} {
		for _, tc := range []struct {
			name    string
			status  int
			code    int
			message string
			bare    bool
		}{
			{"bare-400", 400, 0, "", true},
			{"unrelated-400", 400, -32000, "Invalid request parameters", false},
			{"internal-session", 400, -32603, "Missing session ID", false},
			{"internal-session-timed-out", 400, -32603, "Session not found or timed out", false},
			{"timeout-session", 408, -32000, "Missing session ID", false},
			{"limited-session", 429, -32000, "Missing session ID", false},
			{"server-session", 503, -32000, "Missing session ID", false},
			{"server-auth", 503, -32000, "Unauthorized", false},
		} {
			t.Run(control+"/"+tc.name, func(t *testing.T) {
				base := sessionCredServer(t, "session-authenticates")
				defer base.Close()
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					sid := r.Header.Get("Mcp-Session-Id")
					if req["method"] != "tools/list" ||
						(control != "nosession" || sid != "") && (control != "neverissued" || !strings.HasPrefix(sid, "batesian-never-issued-")) {
						return false
					}
					if tc.bare {
						w.WriteHeader(tc.status)
					} else {
						writeSessionError(w, tc.status, tc.code, req["id"], tc.message)
					}
					return true
				})
				defer srv.Close()
				findings, err := runSessionCred(t, srv)
				if tc.bare && control == "nosession" || strings.HasPrefix(tc.name, "internal-session") {
					if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
						t.Fatalf("bare missing-header refusal: findings=%+v err=%v", findings, err)
					}
				} else if control == "neverissued" {
					assertSessionRisk(t, findings, err, "never-issued session-id control")
				} else if tc.name == "unrelated-400" {
					assertSessionRisk(t, findings, err, "no-session no-credential control")
				} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
					t.Fatalf("transient error: findings=%+v err=%v", findings, err)
				}
			})
		}
	}
}

func TestSessionAsCredential_ListingComparison(t *testing.T) {
	for _, shape := range []string{"same", "reordered", "empty", "both-empty", "disjoint", "public-only", "overlap",
		"paginated", "baseline-paginated", "both-paginated", "both-paginated-empty", "invalid-name"} {
		t.Run(shape, func(t *testing.T) {
			base := sessionCredServer(t, "session-authenticates")
			defer base.Close()
			srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
				if req["method"] != "tools/list" || !strings.HasPrefix(r.Header.Get("Mcp-Session-Id"), "sess-") {
					return false
				}
				names := []string{"private-tool-sentinel", "public-tool-sentinel"}
				cursor := ""
				params, _ := req["params"].(map[string]interface{})
				if _, exists := params["cursor"]; exists {
					t.Error("comparison must not request another page")
				}
				switch shape {
				case "both-empty":
					names = nil
				case "baseline-paginated":
					if r.Header.Get("Authorization") != "" {
						cursor = "baseline-cursor-sentinel"
					}
				case "both-paginated", "both-paginated-empty":
					cursor = "baseline-cursor-sentinel"
					if r.Header.Get("Authorization") == "" {
						cursor = "stripped-cursor-sentinel"
					}
					if shape == "both-paginated-empty" {
						names = nil
					}
				}
				if r.Header.Get("Authorization") == "" {
					switch shape {
					case "reordered":
						names = []string{"public-tool-sentinel", "private-tool-sentinel"}
					case "empty":
						names = nil
					case "disjoint":
						names = []string{"other-tool-sentinel"}
					case "public-only":
						names = []string{"public-tool-sentinel"}
					case "overlap":
						names = []string{"public-tool-sentinel", "other-tool-sentinel"}
					case "paginated":
						cursor = "private-cursor-sentinel"
					case "invalid-name":
						names = []string{""}
					}
				}
				tools := make([]interface{}, 0, len(names))
				for _, name := range names {
					tools = append(tools, map[string]interface{}{"name": name})
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": req["id"],
					"result": map[string]interface{}{"tools": tools, "nextCursor": cursor},
				})
				return true
			})
			defer srv.Close()
			findings, err := runSessionCred(t, srv)
			if shape == "same" || shape == "reordered" || shape == "both-paginated" {
				if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit {
					t.Fatalf("matching listing or first page must confirm: findings=%+v err=%v", findings, err)
				}
			} else {
				assertSessionRisk(t, findings, err, "credentialed listing or first page")
			}
			reported, marshalErr := json.Marshal(findings)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			for _, secret := range []string{"private-tool-sentinel", "public-tool-sentinel", "other-tool-sentinel", "private-cursor-sentinel", "baseline-cursor-sentinel", "stripped-cursor-sentinel", "operator-token", "sess-"} {
				if strings.Contains(string(reported)+fmt.Sprint(err), secret) {
					t.Errorf("report exposed %q", secret)
				}
			}
		})
	}
}

func TestSessionAsCredential_InternalReplayIsInconclusive(t *testing.T) {
	bodies := []string{
		`{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"Authorization service unavailable"}}`,
		`{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"Permission denied"}}`,
	}
	for _, auth := range sessionAuthRefusalCases {
		if !auth.refused {
			bodies = append(bodies, fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":%q}}`, auth.message))
		}
	}
	for _, body := range bodies {
		for _, status := range []int{400, 200, 401, 403, 404} {
			t.Run(fmt.Sprintf("%d/%s", status, body), func(t *testing.T) {
				base := sessionCredServer(t, "session-authenticates")
				defer base.Close()
				var replayCalls atomic.Int32
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					if r.URL.Path != "/mcp" {
						w.WriteHeader(http.StatusNotFound)
						return true
					}
					if req["method"] != "tools/list" {
						return false
					}
					w.Header().Set("Content-Type", "application/json")
					switch {
					case r.Header.Get("Authorization") != "":
						_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"example","inputSchema":{"type":"object"}}]}}`))
					case r.Header.Get("Mcp-Session-Id") == "":
						writeSessionError(w, 400, -32000, req["id"], "Missing session ID")
					case strings.HasPrefix(r.Header.Get("Mcp-Session-Id"), "batesian-never-issued-"):
						w.WriteHeader(http.StatusNotFound)
					default:
						replayCalls.Add(1)
						w.WriteHeader(status)
						_, _ = w.Write([]byte(body))
					}
					return true
				})
				defer srv.Close()
				findings, err := runSessionCred(t, srv)
				if replayCalls.Load() != 1 || len(findings) != 0 {
					t.Fatalf("replay must run without a finding: calls=%d findings=%+v err=%v", replayCalls.Load(), findings, err)
				}
				if status == 401 || status == 403 {
					if err != nil {
						t.Fatalf("HTTP auth denial must be clean: %v", err)
					}
				} else if !errors.Is(err, attack.ErrInconclusive) {
					t.Fatalf("internal replay error must stay inconclusive: %v", err)
				}
			})
		}
	}
}

func TestSessionAsCredential_DeniedReplayCompletesComparison(t *testing.T) {
	for _, auth := range sessionAuthRefusalCases {
		if !auth.refused {
			continue
		}
		t.Run(auth.message, func(t *testing.T) {
			for _, shape := range []string{"null", "429", "503"} {
				for _, status := range []int{200, 400, 401, 403, 422} {
					t.Run(fmt.Sprintf("%s/%d", shape, status), func(t *testing.T) {
						base := sessionCredServer(t, "token-required:neverissued-"+shape)
						defer base.Close()
						srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
							if req["method"] != "tools/list" || r.Header.Get("Authorization") != "" ||
								!strings.HasPrefix(r.Header.Get("Mcp-Session-Id"), "sess-") {
								return false
							}
							writeSessionError(w, status, -32001, req["id"], auth.message)
							return true
						})
						defer srv.Close()
						findings, err := runSessionCred(t, srv)
						if err != nil || len(findings) != 0 {
							t.Fatalf("denied replay must be clean: findings=%+v err=%v", findings, err)
						}
					})
				}
			}
		})
	}
}

func TestSessionAsCredential_NoSessionErrorKinds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   int
		failed bool
	}{
		{"unknown-rpc", 200, -32000, false},
		{"unknown-400", 400, -32000, false},
		{"unknown-422", 422, -32000, false},
		{"plain-400", 400, 0, false},
		{"timeout", 408, -32000, true},
		{"rate-limit", 429, -32000, true},
		{"server-error", 503, -32000, true},
		{"internal-error", 200, -32603, true},
		{"wrong-id", 200, -32000, true},
		{"null", 200, 0, true},
		{"transport", 0, 0, true},
	} {
		for _, mode := range []string{"session-authenticates", "token-required"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				base := sessionCredServer(t, mode)
				defer base.Close()
				var controlCalls, replayCalls atomic.Int32
				srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
					if req["method"] != "tools/list" || r.Header.Get("Authorization") != "" {
						return false
					}
					sid := r.Header.Get("Mcp-Session-Id")
					if sid != "" {
						if strings.HasPrefix(sid, "batesian-never-issued-") {
							controlCalls.Add(1)
						} else {
							replayCalls.Add(1)
						}
						return false
					}
					id := req["id"]
					switch tc.name {
					case "transport":
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
						} else {
							_ = conn.Close()
						}
					case "plain-400":
						http.Error(w, "Request cannot be processed", tc.status)
					case "null":
						_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": nil})
					default:
						if tc.name == "wrong-id" {
							id = 99
						}
						writeSessionError(w, tc.status, tc.code, id, "temporary-control-failure-private")
					}
					return true
				})
				defer srv.Close()
				findings, err := runSessionCred(t, srv)
				if tc.failed {
					if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
						controlCalls.Load() != 0 || replayCalls.Load() != 0 {
						t.Fatalf("failed check must stop without replay: findings=%+v err=%v controls=%d replays=%d",
							findings, err, controlCalls.Load(), replayCalls.Load())
					}
					return
				}
				if controlCalls.Load() == 0 || replayCalls.Load() == 0 {
					t.Fatal("unknown error must reach the other control and replay")
				}
				if mode == "session-authenticates" {
					assertSessionRisk(t, findings, err, "no-session no-credential control")
				} else if err != nil || len(findings) != 0 {
					t.Fatalf("refused replay must be clean: findings=%+v err=%v", findings, err)
				}
			})
		}
	}
}

func TestSessionAsCredential_OneComparisonIndicator(t *testing.T) {
	stats := &sessionCredStats{}
	srv := sessionCredServer(t, "session-authenticates:neverissued-empty-result", stats)
	defer srv.Close()
	findings, err := runSessionCred(t, srv)
	assertSessionRisk(t, findings, err, "never-issued session-id control")
	if stats.initializedAuthed.Load() < 2 {
		t.Fatal("fixture must exercise more than one endpoint")
	}
}

// This shared helper must keep the principal rule's origin/main behavior.
func TestSessionPrincipal_RefusalCompatibility(t *testing.T) {
	for _, message := range []string{"Server not initialized", "Invalid session", "Missing Mcp-Session-Id header"} {
		for _, code := range []int{-32000, -32603} {
			for _, id := range []int{2, 99} {
				t.Run(fmt.Sprintf("%s/%d/%d", message, code, id), func(t *testing.T) {
					var closed atomic.Int32
					base := sessionPrincipalServer(t, "vulnerable", &closed)
					defer base.Close()
					ownerID := ""
					srv := sessionReplyServer(t, base, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
						if req["method"] != "tools/list" {
							return false
						}
						sid := r.Header.Get("Mcp-Session-Id")
						switch r.Header.Get("Authorization") {
						case "Bearer token-a":
							ownerID = sid
						case "Bearer token-b":
							if sid == ownerID {
								writeSessionError(w, 200, code, id, message)
								return true
							}
						}
						return false
					})
					defer srv.Close()
					findings, err := mcpattack.NewSessionPrincipalExecutor(attack.RuleContext{
						ID: "mcp-session-principal-001",
					}).Execute(context.Background(), srv.URL+"/mcp", sessionPrincipalOptions())
					if len(findings) != 0 {
						t.Fatalf("refusal must not produce a finding: %+v", findings)
					}
					if id == 2 && message != "Missing Mcp-Session-Id header" {
						if err != nil {
							t.Fatalf("existing principal refusal must stay clean: %v", err)
						}
					} else if !errors.Is(err, attack.ErrInconclusive) {
						t.Fatalf("unrecognized or mismatched error must stay incomplete: %v", err)
					}
				})
			}
		}
	}
}
