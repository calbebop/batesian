package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/attack/a2a"
)

func continuationTaskID(req map[string]interface{}) string {
	params, _ := req["params"].(map[string]interface{})
	msg, _ := params["message"].(map[string]interface{})
	id, _ := msg["taskId"].(string)
	return id
}

func continuationMessage(req map[string]interface{}) map[string]interface{} {
	params, _ := req["params"].(map[string]interface{})
	msg, _ := params["message"].(map[string]interface{})
	return msg
}

// delegationServer stores continuations so owner readback can verify them.
func delegationServer(mode string, observeRequest ...func(string, string)) *httptest.Server {
	return delegationServerWithControl(mode, nil, observeRequest...)
}

func delegationServerWithControl(mode string, control func(http.ResponseWriter, *http.Request, map[string]interface{}) bool, observeRequest ...func(string, string)) *httptest.Server {
	var mu sync.Mutex
	owner := map[string]string{}
	history := map[string][]map[string]interface{}{}
	lastMessageID := ""
	counter := 0
	readCount := 0
	var pending []map[string]interface{}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		req := readBody(r)
		method, _ := req["method"].(string)
		id := req["id"]
		if control != nil && control(w, r, req) {
			return
		}
		for _, observe := range observeRequest {
			observe(method, fmt.Sprint(id))
		}
		tenant := tenantOf(r)
		contID := continuationTaskID(req)
		if mode == "v1-create-unavailable" && method == "SendMessage" && contID == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if (mode == "v1-create-null" || mode == "v1-create-empty") && method == "SendMessage" && contID == "" {
			var result any
			if mode == "v1-create-empty" {
				result = map[string]any{}
			}
			writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
			return
		}
		if mode == "legacy-only" && !strings.Contains(method, "/") {
			rpcErr(w, id, -32601, "Method not found")
			return
		}

		switch method {
		case "GetTask", "tasks/get":
			params, _ := req["params"].(map[string]interface{})
			taskID, _ := params["id"].(string)
			mu.Lock()
			own, exists := owner[taskID]
			if (mode == "anon-late-error" || mode == "anon-late-accepted") && strings.Contains(fmt.Sprint(id), "-anon-recheck") {
				history[taskID] = append(history[taskID], pending...)
				pending = nil
			}
			stored := append([]map[string]interface{}{}, history[taskID]...)
			echoed := lastMessageID
			if mode == "delayed-legacy-history" && strings.Contains(fmt.Sprint(id), "-cross-") {
				readCount++
				if readCount == 1 && len(stored) > 2 {
					stored = stored[:2]
				}
			}
			if mode == "delayed-history" && len(stored) > 1 {
				readCount++
				event := "history-match"
				if readCount <= 2 {
					stored = stored[:1]
					event = "history-miss"
				}
				for _, observe := range observeRequest {
					observe(event, fmt.Sprint(id))
				}
			}
			mu.Unlock()
			if !exists || (mode == "secure" && tenant != own) || mode == "get-unavailable" {
				rpcErr(w, id, -32001, "task not found")
				return
			}
			task := map[string]interface{}{
				"id": taskID, "contextId": "ctx-" + own, "status": map[string]interface{}{"state": "input-required"},
				"history": stored, "metadata": map[string]string{"lastMessageId": echoed},
			}
			if mode == "omitted-history" && len(stored) == 0 {
				delete(task, "history")
			}
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": task})
		case "SendMessage", "message/send":
			if contID == "" { // task creation
				if mode != "open" && tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				tn := tenant
				if tn == "" {
					tn = "anon"
				}
				mu.Lock()
				counter++
				taskID := fmt.Sprintf("task-%s-%d", tn, counter)
				owner[taskID] = tn
				history[taskID] = []map[string]interface{}{continuationMessage(req)}
				if mode == "empty-history" || mode == "omitted-history" {
					history[taskID] = []map[string]interface{}{}
				}
				mu.Unlock()
				if tenant == "A" && (mode == "owner-create-wrong-id" || mode == "v1-create-wrong-id" && method == "SendMessage") {
					taskResult(w, "other", taskID, "ctx-"+tn)
					return
				}
				taskResult(w, id, taskID, "ctx-"+tn)
				return
			}
			if tenant == "B" {
				switch mode {
				case "anon-unavailable-b-denied":
					w.WriteHeader(http.StatusForbidden)
					return
				case "b-unavailable":
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				case "b-malformed":
					_, _ = w.Write([]byte(`not json`))
					return
				case "b-wrong-id":
					writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": "other", "error": map[string]interface{}{"code": -32001, "message": "task not found"}})
					return
				case "b-mixed":
					if method == "SendMessage" {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					rpcErr(w, id, -32001, "task not found")
					return
				case "b-http-denied":
					w.WriteHeader(http.StatusForbidden)
					return
				case "b-legacy-denied":
					if method == "SendMessage" {
						rpcErr(w, id, -32601, "Method not found")
						return
					}
					rpcErr(w, id, -32001, "task not found")
					return
				}
			}
			// delegated continuation
			mu.Lock()
			own := owner[contID]
			mu.Unlock()
			if tenant == "" {
				switch mode {
				case "anon-late-error", "anon-late-accepted":
					mu.Lock()
					pending = append(pending, continuationMessage(req))
					mu.Unlock()
					if mode == "anon-late-accepted" {
						taskResult(w, id, contID, "ctx-"+own)
					} else {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					return
				case "anon-v1-null-v03-open", "anon-v1-empty-v03-open":
					if method == "SendMessage" {
						var result any
						if mode == "anon-v1-empty-v03-open" {
							result = map[string]any{}
						}
						writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
						return
					}
				case "anon-unavailable", "anon-unavailable-b-denied":
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				case "anon-unsupported":
					rpcErr(w, id, -32601, "Method not found")
					return
				case "anon-wrong-id":
					taskResult(w, "other", contID, "ctx-"+own)
					return
				}
			}
			switch mode {
			case "open", "anon-v1-null-v03-open", "anon-v1-empty-v03-open":
				mu.Lock()
				history[contID] = append(history[contID], continuationMessage(req))
				mu.Unlock()
				taskResult(w, id, contID, "ctx-"+own)
			case "anon-no-op", "empty-history", "omitted-history":
				if tenant != "" {
					mu.Lock()
					history[contID] = append(history[contID], continuationMessage(req))
					mu.Unlock()
				}
				taskResult(w, id, contID, "ctx-"+own)
			case "secure":
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				if tenant != own {
					rpcErr(w, id, -32001, "task not found") // owner-bound continuation
					return
				}
				mu.Lock()
				history[contID] = append(history[contID], continuationMessage(req))
				mu.Unlock()
				taskResult(w, id, contID, "ctx-"+own)
			case "no-op", "get-unavailable", "echo-metadata":
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				if mode == "echo-metadata" {
					mu.Lock()
					lastMessageID, _ = continuationMessage(req)["messageId"].(string)
					mu.Unlock()
				}
				taskResult(w, id, contID, "ctx-"+own)
			case "echo-agent-history":
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				echo := continuationMessage(req)
				echo["role"] = "agent"
				mu.Lock()
				history[contID] = append(history[contID], echo)
				mu.Unlock()
				taskResult(w, id, contID, "ctx-"+own)
			case "echo-id-only-history":
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				msg := continuationMessage(req)
				mu.Lock()
				history[contID] = append(history[contID], map[string]interface{}{
					"role": msg["role"], "taskId": contID, "messageId": msg["messageId"],
				})
				mu.Unlock()
				taskResult(w, id, contID, "ctx-"+own)
			case "error-after-write", "anon-error-after-write", "delayed-legacy-history":
				if tenant == "" && mode != "anon-error-after-write" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				mu.Lock()
				history[contID] = append(history[contID], continuationMessage(req))
				mu.Unlock()
				rpcErr(w, id, -32000, "processing failed after enqueue")
			case "same-context":
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required")
					return
				}
				taskResult(w, id, "task-new-for-"+tenant, "ctx-"+own)
			default: // vulnerable
				if tenant == "" {
					rpcErr(w, id, -32600, "authentication required") // auth enforced...
					return
				}
				mu.Lock()
				history[contID] = append(history[contID], continuationMessage(req))
				mu.Unlock()
				taskResult(w, id, contID, "ctx-"+own)
			}
		default:
			rpcErr(w, id, -32601, "Method not found")
		}
	}))
}

// A stored cross-principal continuation yields a confirmed two-hop finding.
func TestDelegation_Vulnerable(t *testing.T) {
	t.Parallel()
	ts := delegationServer("vulnerable")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 delegation finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Confidence != attack.ConfirmedExploit || f.Severity != "high" {
		t.Errorf("want high/ConfirmedExploit, got %q/%q", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence, "unauthenticated continuation: denied; no stored message observed") {
		t.Errorf("anonymous denial missing from evidence: %s", f.Evidence)
	}
	if len(f.Chain) != 2 || f.Chain[1].Principal != "tenant-b" {
		t.Errorf("expected 2-hop chain with tenant-b continuing, got %+v", f.Chain)
	}
	report, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"task-A-", "ctx-A"} {
		if strings.Contains(string(report), value) {
			t.Errorf("finding contains a task handle or probe value %q: %s", value, report)
		}
	}
	if regexp.MustCompile(`cross-[a-f0-9]{6,12}`).Match(report) {
		t.Errorf("finding contains the generated continuation marker: %s", report)
	}
	if !strings.Contains(f.Evidence, "probe message in owner task history: matched") {
		t.Errorf("finding lost the verified continuation evidence: %s", f.Evidence)
	}
}

func TestDelegationHistoryReadsUseFreshIDs(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	seen := map[string]bool{}
	duplicate := ""
	reads := 0
	ts := delegationServer("vulnerable", func(method, id string) {
		if method != "GetTask" && method != "tasks/get" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		reads++
		if seen[id] {
			duplicate = id
		}
		seen[id] = true
	})
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 1 {
		t.Fatalf("delegation probe: findings=%+v err=%v", findings, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if duplicate != "" || reads < 3 {
		t.Fatalf("task reads=%d, repeated request ID=%q", reads, duplicate)
	}
}

func TestDelegation_PartialTaskCreationRetainsFinding(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"v1-create-unavailable", "v1-create-null", "v1-create-empty"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := delegationServer(mode)
			defer ts.Close()

			findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("want delegation finding and incomplete v1 task setup, got findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestDelegation_OwnerSetupWrongIDIsIncomplete(t *testing.T) {
	t.Parallel()
	ts := delegationServer("owner-create-wrong-id")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want incomplete owner setup without findings, got findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_PartialOwnerSetupWrongIDRetainsFinding(t *testing.T) {
	t.Parallel()
	ts := delegationServer("v1-create-wrong-id")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want partial delegation finding, got findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_AcknowledgedWithoutMutation(t *testing.T) {
	t.Parallel()
	ts := delegationServer("no-op")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 0 {
		t.Fatalf("unchanged task must not confirm a continuation: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_DelayedHistory(t *testing.T) {
	t.Parallel()
	var misses, matches atomic.Int32
	ts := delegationServer("delayed-history", func(event, id string) {
		if !strings.Contains(id, "-cross-") {
			return
		}
		switch event {
		case "history-miss":
			misses.Add(1)
		case "history-match":
			matches.Add(1)
		}
	})
	defer ts.Close()

	findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 1 {
		t.Fatalf("delayed owner history must confirm the stored continuation: findings=%+v err=%v", findings, err)
	}
	if misses.Load() == 0 || matches.Load() == 0 {
		t.Fatalf("B history never changed from missing to stored: misses=%d matches=%d", misses.Load(), matches.Load())
	}
}

func TestDelegation_UnreadableOwnerHistory(t *testing.T) {
	t.Parallel()
	ts := delegationServer("get-unavailable")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 0 {
		t.Fatalf("unreadable owner history must not confirm a continuation: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_MarkerEchoOutsideHistory(t *testing.T) {
	t.Parallel()
	ts := delegationServer("echo-metadata")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 0 {
		t.Fatalf("metadata echo is not task-history evidence: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_AgentEchoInHistory(t *testing.T) {
	t.Parallel()
	ts := delegationServer("echo-agent-history")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 0 {
		t.Fatalf("agent echo is not a stored user continuation: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_IDOnlyEchoInHistory(t *testing.T) {
	t.Parallel()
	ts := delegationServer("echo-id-only-history")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 0 {
		t.Fatalf("message ID alone is not stored-content evidence: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_ErrorAfterWrite(t *testing.T) {
	t.Parallel()
	ts := delegationServer("error-after-write")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 1 {
		t.Fatalf("stored continuation must be reported despite response error: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_AnonymousErrorAfterWrite(t *testing.T) {
	t.Parallel()
	ts := delegationServer("anon-error-after-write")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 0 {
		t.Fatalf("stored anonymous continuation must suppress delegation finding: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_UnjudgedAnonymousControlRetainsFinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ mode, evidence string }{
		{"anon-unavailable", "unobserved; no stored message observed"},
		{"anon-unsupported", "unsupported; no stored message observed"},
		{"anon-wrong-id", "unobserved; no stored message observed"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			ts := delegationServer(tc.mode)
			defer ts.Close()

			findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("want partial delegation finding, got findings=%+v err=%v", findings, err)
			}
			f := findings[0]
			if f.Confidence != attack.RiskIndicator || f.Severity != "medium" {
				t.Errorf("want medium/RiskIndicator, got %q/%q", f.Severity, f.Confidence)
			}
			if !strings.Contains(f.Description, "The unauthenticated control gave no verdict, so the endpoint may accept messages from any caller. Verify that it rejects unauthenticated messages.") {
				t.Errorf("anonymous control manual verification text missing: %s", f.Description)
			}
			if !strings.Contains(findings[0].Evidence, "unauthenticated continuation: "+tc.evidence) {
				t.Fatalf("anonymous control outcome missing from evidence: %s", findings[0].Evidence)
			}
		})
	}
}

func TestDelegation_UnjudgedAnonymousControlPreventsCleanResult(t *testing.T) {
	t.Parallel()
	ts := delegationServer("anon-unavailable-b-denied")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("want incomplete result without findings, got findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_ControlMatchesStoredWire(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		v1Status   int
		v1Code     int
		v03Status  int
		v03Code    int
		v1Task     string
		v03Task    string
		responseID string
		bMode      string
		indicator  bool
		incomplete bool
	}{
		{name: "v1 denial with failed legacy control", v1Status: 401, v03Status: 503, incomplete: true},
		{name: "v1 denial with unresolved legacy send", v1Status: 403, v03Status: 200, v03Task: "same", indicator: true, incomplete: true},
		{name: "legacy denial with unresolved v1 send", v1Status: 200, v1Task: "same", v03Status: 403, bMode: "legacy", indicator: true, incomplete: true},
		{name: "other task completes v1 control", v1Status: 200, v1Task: "other", v03Status: 403},
		{name: "skipped legacy control runs after other task", v1Status: 200, v1Task: "other", v03Status: 403, bMode: "legacy"},
		{name: "delayed legacy write completes matching control", v1Status: 503, v03Status: 403, bMode: "both-delayed", incomplete: true},
		{name: "validation wording is not denial", v1Status: 400, v1Code: -32602, v03Status: 403, indicator: true, incomplete: true},
		{name: "unsupported wording is not denial", v1Status: 404, v1Code: -32004, v03Status: 403, indicator: true, incomplete: true},
		{name: "v1 denial with unsupported legacy version", v1Status: 200, v1Code: -32600, v03Status: 200, v03Code: -32009},
		{name: "v1 denial with rate limited legacy control", v1Status: 403, v03Status: 429, incomplete: true},
		{name: "legacy write with failed v1 control", v1Status: 503, v03Status: 403, bMode: "legacy", incomplete: true},
		{name: "legacy write with unsupported v1 version", v1Status: 200, v1Code: -32009, v03Status: 403, bMode: "legacy"},
		{name: "legacy write cannot borrow v1 denial", v1Status: 403, v03Status: 503, bMode: "legacy", indicator: true, incomplete: true},
		{name: "error after v1 write cannot borrow legacy denial", v1Status: 503, v03Status: 403, bMode: "v1-error", indicator: true, incomplete: true},
		{name: "both writes retain completed legacy control", v1Status: 503, v03Status: 403, bMode: "both", incomplete: true},
		{name: "correlated HTTP 400 auth refusal", v1Status: 400, v1Code: -32600, v03Status: 200, v03Code: -32009},
		{name: "correlated HTTP 404 task refusal", v1Status: 404, v1Code: -32001, v03Status: 200, v03Code: -32009},
		{name: "wrong response ID is not denial", v1Status: 400, v1Code: -32600, v03Status: 503, responseID: "wrong", indicator: true, incomplete: true},
		{name: "null response ID is not denial", v1Status: 200, v1Code: -32600, v03Status: 503, responseID: "null", indicator: true, incomplete: true},
		{name: "redirect is not denial", v1Status: 302, v03Status: 503, indicator: true, incomplete: true},
		{name: "server failure is not denial", v1Status: 503, v1Code: -32600, v03Status: 503, indicator: true, incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mode := "vulnerable"
			if tc.bMode == "v1-error" || tc.bMode == "both" {
				mode = "error-after-write"
			}
			if tc.bMode == "both-delayed" {
				mode = "delayed-legacy-history"
			}
			var legacyControls, crossReads atomic.Int32
			var mu sync.Mutex
			var privateValues []string
			bSends := 0
			ts := delegationServerWithControl(mode, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
				if strings.Contains(fmt.Sprint(req["id"]), "-cross-") {
					crossReads.Add(1)
				}
				taskID := continuationTaskID(req)
				if taskID == "" {
					return false
				}
				msg := continuationMessage(req)
				mu.Lock()
				privateValues = append(privateValues, taskID, fmt.Sprint(msg["contextId"]), fmt.Sprint(msg["messageId"]))
				for _, part := range msg["parts"].([]interface{}) {
					privateValues = append(privateValues, part.(map[string]interface{})["text"].(string))
				}
				if tenantOf(r) == "B" {
					bSends++
				}
				mu.Unlock()
				legacy := req["method"] == "message/send"
				if tenantOf(r) == "B" {
					if tc.bMode == "legacy" && !legacy {
						w.WriteHeader(http.StatusServiceUnavailable)
						return true
					}
					if tc.bMode == "v1-error" && legacy {
						taskResult(w, req["id"], taskID, "ctx-A")
						return true
					}
					return false
				}
				if tenantOf(r) != "" {
					return false
				}
				status, code, reply := tc.v1Status, tc.v1Code, tc.v1Task
				if legacy {
					legacyControls.Add(1)
					status, code, reply = tc.v03Status, tc.v03Code, tc.v03Task
				}
				w.WriteHeader(status)
				if reply != "" {
					if reply == "other" {
						taskID = "private-other-task"
					}
					taskResult(w, req["id"], taskID, "ctx-A")
					return true
				}
				if code != 0 {
					id := req["id"]
					switch tc.responseID {
					case "wrong":
						id = "private-wrong-response-id"
					case "null":
						id = nil
					}
					message := "private-server-content"
					if code == -32600 {
						message = "authentication required: " + message
					}
					if code == -32602 || code == -32004 {
						message = "not allowed: authentication required: " + message
					}
					rpcErr(w, id, code, message)
				}
				return true
			})
			defer ts.Close()

			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 1 || (err != nil) != tc.incomplete || errors.Is(err, attack.ErrInconclusive) != tc.incomplete {
				t.Fatalf("want one finding, incomplete=%v: findings=%+v err=%v", tc.incomplete, findings, err)
			}
			f := findings[0]
			if tc.indicator {
				if f.Severity != "medium" || f.Confidence != attack.RiskIndicator {
					t.Errorf("want medium indicator: %+v", f)
				}
			} else if f.Severity != "high" || f.Confidence != attack.ConfirmedExploit {
				t.Errorf("want high confirmed finding: %+v", f)
			}
			wire := "SendMessage"
			if tc.bMode == "legacy" || tc.bMode == "both" || tc.bMode == "both-delayed" {
				wire = "message/send"
			}
			if !strings.Contains(f.Evidence, "verified continuation wire: "+wire) {
				t.Errorf("wrong stored wire: %s", f.Evidence)
			}
			if tc.v1Task == "same" || tc.v03Task == "same" {
				if !strings.Contains(f.Evidence, "acknowledged send remains unresolved") {
					t.Errorf("unresolved send missing from evidence: %s", f.Evidence)
				}
			}
			if tc.v1Task == "other" && tc.bMode == "" && !strings.Contains(f.Evidence, "sent to another task") {
				t.Errorf("other-task control missing from evidence: %s", f.Evidence)
			}
			if tc.v1Task != "" && tc.bMode == "legacy" && legacyControls.Load() != 1 {
				t.Fatalf("skipped legacy control was not run exactly once: %d", legacyControls.Load())
			}
			if tc.bMode == "both-delayed" && crossReads.Load() < 2 {
				t.Fatalf("polling stopped before the delayed legacy write: %d", crossReads.Load())
			}
			report, marshalErr := json.Marshal(findings)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if bSends == 0 {
				t.Fatal("fixture never exercised B's continuation")
			}
			privateValues = append(privateValues, "private-server-content", "private-wrong-response-id", "private-other-task", "tok-a", "tok-b")
			for _, value := range privateValues {
				if strings.Contains(string(report)+fmt.Sprint(err), value) {
					t.Errorf("report leaked a private fixture value")
				}
			}
		})
	}
}

func TestDelegation_FinalControlRetainsVerifiedWrite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		from   int
	}{
		{"rate limited", http.StatusTooManyRequests, 0},
		{"unavailable", http.StatusServiceUnavailable, 0},
		{"cancelled", 0, 0},
		{"readable then failed", http.StatusServiceUnavailable, 1},
		{"last read failed", http.StatusServiceUnavailable, 2},
		{"last read cancelled", 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ts := delegationServerWithControl("vulnerable", func(w http.ResponseWriter, _ *http.Request, req map[string]interface{}) bool {
				id := fmt.Sprint(req["id"])
				if strings.Contains(id, "-anon-recheck") {
					for attempt := 0; attempt < tc.from; attempt++ {
						if strings.Contains(id, fmt.Sprintf("-anon-recheck-%d-", attempt)) {
							return false
						}
					}
					if tc.status == 0 {
						cancel()
						w.WriteHeader(http.StatusServiceUnavailable)
					} else {
						w.WriteHeader(tc.status)
					}
					return true
				}
				return false
			})
			defer ts.Close()
			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				Execute(ctx, ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("failed final control lost B's verified write: findings=%+v err=%v", findings, err)
			}
			f := findings[0]
			if f.Severity != "medium" || f.Confidence != attack.RiskIndicator || !strings.Contains(f.Evidence, "final history check incomplete") {
				t.Errorf("want indicator with incomplete final control: %+v", f)
			}
		})
	}
}

func TestDelegation_LateAnonymousWriteSettlesControl(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode         string
		partialSetup bool
	}{
		{"anon-late-error", false},
		{"anon-late-error", true},
		{"anon-late-accepted", false},
		{"anon-late-accepted", true},
	} {
		t.Run(fmt.Sprintf("%s/partial-setup=%v", tc.mode, tc.partialSetup), func(t *testing.T) {
			t.Parallel()
			ts := delegationServerWithControl(tc.mode, func(w http.ResponseWriter, _ *http.Request, req map[string]interface{}) bool {
				if tc.partialSetup && req["method"] == "SendMessage" && continuationTaskID(req) == "" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
				return false
			})
			defer ts.Close()
			findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 0 || (err != nil) != tc.partialSetup || errors.Is(err, attack.ErrInconclusive) != tc.partialSetup {
				t.Fatalf("late anonymous write must settle only the control: findings=%+v err=%v", findings, err)
			}
			if err != nil && strings.Contains(err.Error(), "anonymous") {
				t.Errorf("resolved anonymous control still marked incomplete: %v", err)
			}
		})
	}
}

func TestDelegation_LegacyOnly(t *testing.T) {
	t.Parallel()
	ts := delegationServer("legacy-only")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil || len(findings) != 1 {
		t.Fatalf("expected verified v0.3 continuation: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_NewTaskInSameContext(t *testing.T) {
	t.Parallel()
	ts := delegationServer("same-context")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 0 {
		t.Fatalf("new task in A's context is not an A-task continuation: findings=%+v err=%v", findings, err)
	}
}

// Owner-bound continuations produce no finding.
func TestDelegation_Secure(t *testing.T) {
	t.Parallel()
	ts := delegationServer("secure")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against owner-bound continuation, got %d: %+v", len(findings), findings)
	}
}

func TestDelegation_UnobservedContinuation(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"b-unavailable", "b-malformed", "b-wrong-id", "b-mixed"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := delegationServer(mode)
			defer ts.Close()

			findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 0 {
				t.Fatalf("unobserved B continuation must be inconclusive: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestDelegation_ExplicitContinuationDenial(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"b-http-denied", "b-legacy-denied", "b-version-denied"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := delegationServerWithControl(mode, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
				if mode != "b-version-denied" || tenantOf(r) != "B" || continuationTaskID(req) == "" {
					return false
				}
				if req["method"] == "SendMessage" {
					w.WriteHeader(http.StatusForbidden)
				} else {
					rpcErr(w, req["id"], -32009, "version not supported")
				}
				return true
			})
			defer ts.Close()

			findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if err != nil || len(findings) != 0 {
				t.Fatalf("explicit B denial must be clean: findings=%+v err=%v", findings, err)
			}
		})
	}
}

// A stored anonymous continuation belongs to the unauthenticated-access rules.
func TestDelegation_OpenServerIsNotADelegationBreak(t *testing.T) {
	t.Parallel()
	ts := delegationServer("open")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings against a fully-open server, got %d: %+v", len(findings), findings)
	}
}

func TestDelegation_EmptyV1ControlFallsBackToOpenV03(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"anon-v1-null-v03-open", "anon-v1-empty-v03-open"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := delegationServer(mode)
			defer ts.Close()

			findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if err != nil || len(findings) != 0 {
				t.Fatalf("open v0.3 anonymous continuation must suppress delegation finding: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestDelegation_AcknowledgedAnonymousNoOp(t *testing.T) {
	t.Parallel()
	// A no-op and a write queued beyond the polling window look identical.
	for _, tc := range []struct {
		mode    string
		bLegacy bool
	}{
		{"anon-no-op", false},
		{"empty-history", false},
		{"omitted-history", false},
		{"anon-no-op", true},
	} {
		t.Run(fmt.Sprintf("%s/legacy=%v", tc.mode, tc.bLegacy), func(t *testing.T) {
			t.Parallel()
			ts := delegationServerWithControl(tc.mode, func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
				if tc.bLegacy && tenantOf(r) == "B" && req["method"] == "SendMessage" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
				return false
			})
			defer ts.Close()

			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 1 {
				t.Fatalf("unresolved anonymous acknowledgement must retain B's write: findings=%+v err=%v", findings, err)
			}
			f := findings[0]
			if f.Confidence != attack.RiskIndicator || f.Severity != "medium" {
				t.Errorf("want medium/RiskIndicator, got %q/%q", f.Severity, f.Confidence)
			}
			if !strings.Contains(f.Evidence, "unauthenticated continuation: accepted; no stored message observed") {
				t.Errorf("anonymous acknowledgement missing from evidence: %s", f.Evidence)
			}
		})
	}
}

func TestDelegation_EmptyHistoryBeforeCrossPrincipalSend(t *testing.T) {
	t.Parallel()
	ts := delegationServer("empty-history")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 1 {
		t.Fatalf("empty owner history must not hide a stored B continuation: findings=%+v err=%v", findings, err)
	}
}

func TestDelegation_OmittedHistoryBeforeCrossPrincipalSend(t *testing.T) {
	t.Parallel()
	ts := delegationServer("omitted-history")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 1 {
		t.Fatalf("omitted history must not hide a stored B continuation: findings=%+v err=%v", findings, err)
	}
}

// Cross-principal checks need two identities.
func TestDelegation_RequiresTwoPrincipals(t *testing.T) {
	t.Parallel()
	ts := delegationServer("vulnerable")
	defer ts.Close()

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()[:1]...))
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("one principal cannot exercise a cross-principal rule; want ErrInconclusive, got %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings, got %d", len(findings))
	}
}

// A blackboard task remains usable when task creation is disabled.
func TestDelegation_ConsumesBlackboardTaskID(t *testing.T) {
	t.Parallel()
	const preTask = "task-tenant-a-upstream"
	var mu sync.Mutex
	var history []map[string]interface{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		req := readBody(r)
		method, _ := req["method"].(string)
		id := req["id"]
		tenant := tenantOf(r)
		contID := continuationTaskID(req)

		if method == "GetTask" || method == "tasks/get" {
			params, _ := req["params"].(map[string]interface{})
			if params["id"] != preTask || tenant != "A" {
				rpcErr(w, id, -32001, "task not found")
				return
			}
			mu.Lock()
			stored := append([]map[string]interface{}(nil), history...)
			mu.Unlock()
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": map[string]interface{}{
				"id": preTask, "contextId": "ctx-upstream", "status": map[string]string{"state": "working"}, "history": stored,
			}})
			return
		}
		if method != "SendMessage" && method != "message/send" {
			rpcErr(w, id, -32601, "Method not found")
			return
		}
		if contID == "" {
			rpcErr(w, id, -32600, "task creation disabled") // force reliance on the artifact
			return
		}
		if tenant == "" {
			rpcErr(w, id, -32600, "authentication required") // unauth continuation rejected
			return
		}
		mu.Lock()
		history = append(history, continuationMessage(req))
		mu.Unlock()
		taskResult(w, id, contID, "ctx-upstream") // wrong-principal continuation accepted
	}))
	defer ts.Close()

	bb := attack.NewBlackboard()
	bb.Publish(attack.Artifact{
		Kind:      attack.ArtifactTaskID,
		Value:     preTask,
		Principal: "tenant-a",
		Producer:  "a2a-multitenant-isolation-001",
		Meta:      map[string]string{"contextId": "ctx-upstream"},
	})

	findings, err := a2a.NewDelegationIntegrityExecutor(testRuleCtx()).
		ExecuteChained(context.Background(), ts.URL, mtOpts(tenantPrincipals()...), bb)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding consuming the blackboard task-id, got %d: %+v", len(findings), findings)
	}
	if c := findings[0].Chain; len(c) != 2 || !strings.Contains(c[0].Action, "consumed from blackboard") {
		t.Errorf("expected hop 1 to cite blackboard provenance, got %+v", c)
	}
	report, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{preTask, "ctx-upstream"} {
		if strings.Contains(string(report), value) {
			t.Errorf("blackboard finding contains a task handle or probe value %q: %s", value, report)
		}
	}
	if regexp.MustCompile(`cross-[a-f0-9]{6,12}`).Match(report) {
		t.Errorf("blackboard finding contains the generated continuation marker: %s", report)
	}
}

// A new task for B does not prove a continuation of A's task.
func TestDelegationIntegrity_NewTaskForUnknownIDIsNotAContinuation(t *testing.T) {
	t.Parallel()
	var bSends atomic.Int32
	var ownerReads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, ".well-known") {
			writeJSON(w, map[string]interface{}{"name": "scoped", "url": "http://" + r.Host + "/", "version": "1.0"})
			return
		}
		req := readBody(r)
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch req["method"] {
		case "GetTask", "tasks/get":
			ownerReads.Add(1)
			writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": req["id"], "result": map[string]interface{}{
				"id": "task-owner", "status": map[string]string{"state": "working"},
				"history": []interface{}{},
			}})
		case "SendMessage", "message/send":
			taskID := "task-owner"
			if token == "tok-b" && continuationTaskID(req) == "task-owner" {
				bSends.Add(1)
				taskID = "task-b"
			}
			taskResult(w, req["id"], taskID, "ctx-own")
		default:
			rpcErr(w, req["id"], -32601, "Method not found")
		}
	}))
	defer srv.Close()

	exec := a2a.NewDelegationTestExecutor(testRuleCtx())
	findings, err := exec.Execute(context.Background(), srv.URL, attack.Options{
		TimeoutSeconds: 5,
		Principals: []attack.Principal{
			{Name: "a", Token: "tok-a"},
			{Name: "b", Token: "tok-b"},
		},
	})
	if !errors.Is(err, attack.ErrInconclusive) {
		t.Fatalf("unverified new-task response must be inconclusive, got %v", err)
	}
	if bSends.Load() == 0 || ownerReads.Load() == 0 {
		t.Fatalf("fixture missed B's continuation or owner readback: sends=%d reads=%d", bSends.Load(), ownerReads.Load())
	}
	if len(findings) != 0 {
		t.Errorf("FALSE POSITIVE: B got its own new task, not A's; got %d finding(s): %s",
			len(findings), findings[0].Title)
	}
}

func TestDelegation_BCredentialAndErrorClassification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		status     int
		code       int
		message    string
		incomplete bool
	}{
		{"rejected credential", 401, 0, "", true},
		{"authentication failure", 200, -32600, "authentication failed", true},
		{"not authenticated", 200, -32600, "caller is not authenticated", true},
		{"missing authentication", 400, -32600, "authentication required", true},
		{"expired credential", 404, -32600, "expired credential", true},
		{"validation", 200, -32602, "Additional properties are not allowed", true},
		{"validation HTTP 400", 400, -32602, "authentication required", true},
		{"unsupported", 404, -32004, "not allowed", true},
		{"forbidden", 403, 0, "", false},
		{"hidden task", 200, -32001, "authentication required", false},
		{"permission denied", 200, -32600, "permission denied", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var bSends atomic.Int32
			ts := delegationServerWithControl("vulnerable", func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
				if tenantOf(r) != "B" || continuationTaskID(req) == "" {
					return false
				}
				bSends.Add(1)
				w.WriteHeader(tc.status)
				if tc.code != 0 {
					rpcErr(w, req["id"], tc.code, tc.message)
				}
				return true
			})
			defer ts.Close()
			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 0 || errors.Is(err, attack.ErrInconclusive) != tc.incomplete || (err != nil) != tc.incomplete {
				t.Fatalf("want no finding, incomplete=%v: findings=%+v err=%v", tc.incomplete, findings, err)
			}
			if bSends.Load() != 2 {
				t.Fatalf("B's two wires were not tested: %d", bSends.Load())
			}
		})
	}
}

func TestDelegation_UnsettledAnonymousSendWithBDenied(t *testing.T) {
	t.Parallel()
	for _, wire := range []string{"SendMessage", "message/send"} {
		t.Run(wire, func(t *testing.T) {
			t.Parallel()
			ts := delegationServerWithControl("b-http-denied", func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
				taskID := continuationTaskID(req)
				if tenantOf(r) != "" || taskID == "" || req["method"] != wire {
					return false
				}
				taskResult(w, req["id"], taskID, "ctx-A")
				return true
			})
			defer ts.Close()
			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 0 || err != nil {
				t.Fatalf("unsettled anonymous send alone must not qualify B's denial: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestDelegation_SkippedControlReadback(t *testing.T) {
	t.Parallel()
	for _, otherTask := range []bool{false, true} {
		t.Run(fmt.Sprintf("other-task=%v", otherTask), func(t *testing.T) {
			t.Parallel()
			var legacyControls, rechecks atomic.Int32
			ts := delegationServerWithControl("anon-late-accepted", func(w http.ResponseWriter, r *http.Request, req map[string]interface{}) bool {
				if strings.Contains(fmt.Sprint(req["id"]), "-anon-recheck") {
					rechecks.Add(1)
				}
				taskID := continuationTaskID(req)
				if taskID == "" {
					return false
				}
				if tenantOf(r) == "" {
					if req["method"] == "message/send" {
						legacyControls.Add(1)
						return false
					}
					if otherTask {
						taskID = "other-task"
					}
					taskResult(w, req["id"], taskID, "ctx-A")
					return true
				}
				if tenantOf(r) == "B" && req["method"] == "SendMessage" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
				return false
			})
			defer ts.Close()
			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				Execute(context.Background(), ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 0 || err != nil || legacyControls.Load() != 1 || rechecks.Load() == 0 {
				t.Fatalf("skipped control must run and settle through readback: findings=%+v err=%v controls=%d rechecks=%d",
					findings, err, legacyControls.Load(), rechecks.Load())
			}
		})
	}
}

func TestDelegation_ExecuteChainedTenantRouting(t *testing.T) {
	t.Parallel()
	for _, reuse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reuse=%v", reuse), func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			history := []map[string]interface{}{}
			var routed, bSends atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, ".well-known") {
					writeJSON(w, map[string]interface{}{"supportedInterfaces": []map[string]string{{
						"url": "http://" + r.Host + "/", "protocolBinding": "JSONRPC",
						"protocolVersion": "1.0", "tenant": "routing-tenant",
					}}})
					return
				}
				req := readBody(r)
				if req["method"] != "SendMessage" && req["method"] != "GetTask" {
					rpcErr(w, req["id"], -32601, "Method not found")
					return
				}
				params, _ := req["params"].(map[string]interface{})
				if params["tenant"] != "routing-tenant" {
					rpcErr(w, req["id"], -32602, "tenant required")
					return
				}
				routed.Add(1)
				if req["method"] == "GetTask" {
					mu.Lock()
					defer mu.Unlock()
					writeJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": req["id"], "result": map[string]interface{}{
						"id": "owner-task", "status": map[string]string{"state": "working"}, "history": history,
					}})
					return
				}
				if tenantOf(r) == "" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if tenantOf(r) == "B" && continuationTaskID(req) == "owner-task" {
					bSends.Add(1)
					mu.Lock()
					history = append(history, continuationMessage(req))
					mu.Unlock()
				}
				taskResult(w, req["id"], "owner-task", "owner-context")
			}))
			defer ts.Close()
			bb := attack.NewBlackboard()
			if reuse {
				bb.Publish(attack.Artifact{Kind: attack.ArtifactTaskID, Value: "owner-task", Principal: "tenant-a",
					Meta: map[string]string{"contextId": "owner-context"}})
			}
			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				ExecuteChained(context.Background(), ts.URL, mtOpts(tenantPrincipals()...), bb)
			if err != nil || len(findings) != 1 {
				t.Fatalf("direct chained routing: findings=%+v err=%v", findings, err)
			}
			if routed.Load() == 0 || bSends.Load() != 1 || findings[0].Confidence != attack.ConfirmedExploit {
				t.Fatalf("routed continuation was not confirmed: routed=%d B sends=%d findings=%+v", routed.Load(), bSends.Load(), findings)
			}
		})
	}
}

func TestDelegation_CancelledBeforeObservationHasNoFinding(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"-anon-", "-cross-"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ts := delegationServerWithControl("no-op", func(w http.ResponseWriter, _ *http.Request, req map[string]interface{}) bool {
				id := fmt.Sprint(req["id"])
				if strings.HasPrefix(id, "batesian-deleg-get-") && strings.Contains(id, phase) {
					cancel()
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
				return false
			})
			defer ts.Close()
			findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
				Execute(ctx, ts.URL, mtOpts(tenantPrincipals()...))
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled check must be incomplete without a finding: findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestDelegation_CrossReadCancellationRetainsObservedWrite(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var reads atomic.Int32
	ts := delegationServerWithControl("delayed-legacy-history", func(w http.ResponseWriter, _ *http.Request, req map[string]interface{}) bool {
		id := fmt.Sprint(req["id"])
		if strings.HasPrefix(id, "batesian-deleg-get-") && strings.Contains(id, "-cross-") && reads.Add(1) > 1 {
			cancel()
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		// Neither anonymous wire has a completed control.
		if strings.HasPrefix(id, "batesian-deleg-cont-anon-") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	})
	defer ts.Close()
	findings, err := a2a.NewDelegationTestExecutor(testRuleCtx()).
		Execute(ctx, ts.URL, mtOpts(tenantPrincipals()...))
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost the observed write: findings=%+v err=%v", findings, err)
	}
	if findings[0].Severity != "medium" || findings[0].Confidence != attack.RiskIndicator {
		t.Fatalf("cancelled control was confirmed: %+v", findings[0])
	}
}
