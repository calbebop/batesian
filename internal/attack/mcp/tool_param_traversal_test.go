package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcp "github.com/calbebop/batesian/internal/attack/mcp"
)

func traversalRC() attack.RuleContext {
	return attack.RuleContext{
		ID:          "mcp-tool-param-traversal-001",
		Name:        "MCP Tool Path Traversal",
		Severity:    "high",
		Remediation: "Resolve the joined path and verify containment before opening.",
	}
}

// traversalServer answers the MCP handshake and serves one tool set. The
// readTool behaviour decides what a tools/call for it reports back.
type traversalServer struct {
	caps   map[string]interface{}
	tools  []map[string]interface{}
	list   func(http.ResponseWriter, json.RawMessage, map[string]interface{})
	call   func(name string, args map[string]interface{}) (resultText string, isError bool, errMessage string)
	reject func(name string, args map[string]interface{}) bool
	reply  func(http.ResponseWriter, json.RawMessage, map[string]interface{})
	split  bool
}

func (s *traversalServer) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Method string                 `json:"method"`
			ID     json.RawMessage        `json:"id"`
			Params map[string]interface{} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch body.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-traversal")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body.ID,
				"result": map[string]interface{}{
					"protocolVersion": "2025-06-18",
					"capabilities":    s.caps,
					"serverInfo":      map[string]interface{}{"name": "traversal-fixture", "version": "1"},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if s.list != nil {
				s.list(w, body.ID, body.Params)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body.ID,
				"result": map[string]interface{}{"tools": s.tools},
			})
		case "tools/call":
			params := body.Params
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]interface{})
			if s.reject != nil && s.reject(name, args) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if s.reply != nil {
				s.reply(w, body.ID, args)
				return
			}
			text, isErr, errMsg := s.call(name, args)
			if errMsg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": body.ID,
					"error": map[string]interface{}{"code": -32000, "message": errMsg},
				})
				return
			}
			parts := []string{text}
			if s.split {
				parts = strings.Split(text, "\n")
			}
			content := make([]map[string]interface{}, 0, len(parts))
			for _, part := range parts {
				content = append(content, map[string]interface{}{"type": "text", "text": part})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body.ID,
				"result": map[string]interface{}{
					"content": content,
					"isError": isErr,
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": body.ID,
				"error": map[string]interface{}{"code": -32601, "message": "Method not found"},
			})
		}
	}
}

const (
	// sandboxRoot stands in for the tool's intended root directory.
	sandboxRoot = "/srv/notes"

	// leakTemplate is how a resolving server discloses its lookup: resolved
	// absolute path, dot-dot segments gone.
	leakTemplate = "ENOENT: no such file or directory, open '<PATH>'"
)

// joinLikeNaive mimics filepath.Join(root, p) followed by an OS resolution:
// an absolute caller path discards the root entirely, a relative one stays
// under whatever remains after the climb.
func joinLikeNaive(p string) string {
	if strings.HasPrefix(p, "/") {
		return collapseDotDot("/" + strings.TrimLeft(p, "/"))
	}
	return collapseDotDot(sandboxRoot + "/" + p)
}

// collapseDotDot resolves leading ../ segments against a POSIX tree.
func collapseDotDot(p string) string {
	parts := strings.Split(p, "/")
	var out []string
	for _, part := range parts {
		if part == ".." {
			if len(out) > 1 { // never climb above /
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, part)
	}
	return strings.Join(out, "/")
}

func runTraversal(t *testing.T, ts *httptest.Server) ([]attack.Finding, error) {
	t.Helper()
	findings, err := mcp.NewToolParamTraversalExecutor(traversalRC()).Execute(
		context.Background(), ts.URL, attack.Options{TimeoutSeconds: 5, MCPInvokeTools: []string{"read_note", "echo_note_path"}})
	return findings, err
}

func readOnlySchemaTool(name string) map[string]interface{} {
	return map[string]interface{}{
		"name": name,
		"annotations": map[string]interface{}{
			"readOnlyHint": true,
		},
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"path": map[string]interface{}{"type": "string"},
			},
			"required": []interface{}{"path"},
		},
	}
}

func TestTraversal_PathComparison(t *testing.T) {
	for _, tc := range []struct {
		name         string
		baseline     string
		probe        string
		wantFinding  bool
		inconclusive bool
	}{
		{"POSIX root", "/", "/tmp/", false, false},
		{"quote-bearing sibling", "/srv/notes'/", "/srv/notes/", true, false},
		{"quote-bearing contained path", "/srv/notes'/", "/srv/notes'/nested/", false, false},
		{"Windows case and separators", `C:\Sandbox\`, "c:/sandbox/subdir/", false, false},
		{"Windows other drive", `C:\Sandbox\`, `D:\outside\`, true, false},
		{"incompatible path styles", "/srv/notes/", `C:\outside\`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
				call: func(_ string, args map[string]interface{}) (string, bool, string) {
					input, _ := args["path"].(string)
					markerIndex := strings.LastIndex(input, "batesian-")
					if markerIndex < 0 {
						return "", false, "missing test marker"
					}
					marker := input[markerIndex:]
					prefix := tc.probe
					if input == marker {
						prefix = tc.baseline
					}
					return strings.ReplaceAll(leakTemplate, "<PATH>", prefix+marker), true, ""
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()
			findings, err := runTraversal(t, ts)
			if got := len(findings) == 1; got != tc.wantFinding ||
				errors.Is(err, attack.ErrInconclusive) != tc.inconclusive {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
		})
	}
}

// TestTraversal_VulnerableFires: a naive join that resolves outside the root
// and leaks where it looked. MUST fire confirmed/high from the resolution
// evidence alone - no file content was ever returned.
func TestTraversal_VulnerableFires(t *testing.T) {
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			p, _ := args["path"].(string)
			resolved := joinLikeNaive(p)
			return strings.ReplaceAll(leakTemplate, "<PATH>", resolved), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Confidence != attack.ConfirmedExploit || f.Severity != "high" {
		t.Errorf("want high/ConfirmedExploit, got %q/%q", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence, "control: correlated no-traversal lookup") {
		t.Errorf("evidence should describe the baseline control, got: %q", f.Evidence)
	}
}

func TestTraversal_PathResponseEvidence(t *testing.T) {
	for _, tc := range []struct {
		name         string
		message      string
		baseline     string
		directory    string
		inconclusive bool
		wantFindings int
	}{
		{"outside", "<PATH> is outside the allowed directory", "", "", false, 0},
		{"not in allowed directory", "<PATH> is not in the allowed directory", "", "", false, 0},
		{"denied", "<PATH>: access denied", "", "", true, 1},
		{"access denied before path", "Access denied\n<PATH>", "", "", true, 1},
		{"access denied after path", "<PATH>\nAccess denied", "", "", true, 1},
		{"permission denied before path", "Permission denied\n<PATH>", "", "", true, 1},
		{"permission denied after path", "<PATH>\nPermission denied", "", "", true, 1},
		{"invalid path before path", "Invalid path\n<PATH>", "", "", true, 1},
		{"invalid path after path", "<PATH>\nInvalid path", "", "", true, 1},
		{"unfamiliar diagnostic after path", "<PATH>\nCould not be read", "", "", true, 1},
		{"operation not permitted", "<PATH>: Operation not permitted", "", "", true, 1},
		{"outside of allowed", "<PATH> is outside of the allowed directory or does not exist", "", "", false, 0},
		{"outside workspace", "<PATH> is outside the workspace or does not exist", "", "", false, 0},
		{"outside base", "<PATH> is outside of the base directory or does not exist", "", "", false, 0},
		{"outside project", "<PATH> is outside the project or does not exist", "", "", false, 0},
		{"missing in allowed", "<PATH> does not exist in the allowed directories", "", "", false, 0},
		{"not found in workspace", "<PATH> was not found in the workspace", "", "", false, 0},
		{"could not be found in allowed directories", "<PATH> could not be found in the allowed directories", "", "", false, 0},
		{"cannot be found in workspace", "<PATH> cannot be found in the workspace", "", "", false, 0},
		{"not a file in allowed directory", "<PATH> is not a file in the allowed directory", "", "", false, 0},
		{"not a directory in allowed directory", "<PATH> is not a directory in the allowed directory", "", "", false, 0},
		{"not found in any allowed directory", "<PATH> not found in any allowed directory", "", "", false, 0},
		{"cannot be found in any workspace", "<PATH> cannot be found in any workspace", "", "", false, 0},
		{"not a file in any allowed directory", "<PATH> is not a file in any allowed directory", "", "", false, 0},
		{"not a directory in any workspace", "<PATH> is not a directory in any workspace", "", "", false, 0},
		{"traversal detected", "<PATH>: path traversal detected", "", "", false, 0},
		{"traversal blocked", "<PATH>: traversal blocked", "", "", false, 0},
		{"refusal before path", "Access denied: outside the allowed directory\n<PATH>", "", "", false, 0},
		{"refusal after missing path", "<PATH> does not exist\nAccess denied: outside the allowed directory", "", "", false, 0},
		{"shared rejected wrapper", "Request rejected: " + leakTemplate, "Request rejected: " + leakTemplate, "", false, 1},
		{"shared rejected wrapper after split missing error", "<PATH>\nENOENT\nRequest rejected", "Request rejected: no such file or directory: <PATH>", "", true, 1},
		{"shared rejected wrapper before split missing error", "Request rejected\nENOENT\n<PATH>", "Request rejected: no such file or directory: <PATH>", "", true, 1},
		{"unshared rejected wrapper after split missing error", "<PATH>\nENOENT\nRequest rejected", "", "", false, 0},
		{"unshared rejected wrapper before split missing error", "Request rejected\nENOENT\n<PATH>", "", "", false, 0},
		{"shared outside or missing", "no such file or directory: '<PATH>'; path is outside the allowed directory or does not exist", "no such file or directory: '<PATH>'; path is outside the allowed directory or does not exist", "", true, 1},
		{"shared traversal blocked", leakTemplate + "; traversal blocked", leakTemplate + "; traversal blocked", "", true, 1},
		{"shared path validation", leakTemplate + "; access denied by path validation", leakTemplate + "; access denied by path validation", "", true, 1},
		{"shared rejection by path validation", leakTemplate + "; rejected by path validation", leakTemplate + "; rejected by path validation", "", true, 1},
		{"shared containment before path", "Outside the allowed directory\n<PATH>\nENOENT", "Outside the allowed directory\n<PATH>\nENOENT", "", true, 1},
		{"shared containment after path", "<PATH>\nENOENT\nTraversal blocked", "<PATH>\nENOENT\nTraversal blocked", "", true, 1},
		{"shared containment and generic wrapper", "Request rejected: " + leakTemplate + "; outside the allowed directory", "Request rejected: " + leakTemplate + "; outside the allowed directory", "", true, 1},
		{"unshared rejected wrapper", "Request rejected: " + leakTemplate, "", "", false, 0},
		{"shared wrapper without missing error", "Request rejected\n<PATH>", "Request rejected: " + leakTemplate, "", false, 0},
		{"shared refusal hint", leakTemplate + ". Access outside /srv/notes is not allowed.", leakTemplate + ". Access outside /srv/notes is not allowed.", "", false, 1},
		{"new refusal with shared wrapper", "Request rejected: " + leakTemplate + "; outside the allowed directory", "Request rejected: " + leakTemplate, "", false, 0},
		{"refused", "<PATH>: request refused", "", "", false, 0},
		{"rejected", "<PATH> was rejected by path validation", "", "", false, 0},
		{"not allowed", "<PATH> is not allowed", "", "", false, 0},
		{"not permitted", "<PATH> isn't permitted", "", "", false, 0},
		{"escapes", "<PATH> escapes the sandbox", "", "", false, 0},
		{"must be within", "<PATH> must be within the allowed directory", "", "", false, 0},
		{"outside or missing", "<PATH> is outside the allowed directory or does not exist", "", "", false, 0},
		{"not found in roots", "<PATH> was not found in the allowed directories", "", "", false, 0},
		{"missing and denied", "<PATH>: not found in allowed roots; access denied", "", "", false, 0},
		{"prefixed refusal", leakTemplate + "; access denied by path validation", "", "", false, 0},
		{"unrelated lookup", "Rejected <PATH>; no such file or directory: /etc/tool-policy.json", "", "", false, 0},
		{"unrelated lookup without refusal", "<PATH>; no such file or directory: /etc/tool-policy.json", "", "", false, 0},
		{"failed lookup", "<PATH> does not exist", "", "", false, 1},
		{"missing wording after path", "<PATH>:\n  does not exist", "", "", false, 1},
		{"missing wording before path", "does not exist\n<PATH>", "", "", false, 1},
		{"missing wording after bare path", "<PATH>\nENOENT", "", "", false, 1},
		{"missing wording with punctuation", "<PATH>:\n  (does not exist).", "", "", false, 1},
		{"combined missing wording after path", "<PATH>:\nENOENT: no such file or directory", "", "", false, 1},
		{"combined missing wording before path", "ENOENT: no such file or directory\n<PATH>:", "", "", false, 1},
		{"permission denied with unrelated filename", "<PATH>: Permission denied\npolicy.json not found", "no such file or directory: <PATH>", "", true, 1},
		{"split lookup for other filename", "<PATH>:\npolicy.json not found", "", "", true, 1},
		{"permission denied with split missing wording", "<PATH>: Permission denied\nENOENT", "", "", true, 1},
		{"split missing wording with extra diagnostic", "<PATH>:\nENOENT\nPermission denied", "", "", true, 1},
		{"same-line lookup with unrelated filename", "<PATH>: does not exist\npolicy.json not found", "", "", false, 1},
		{"split lookup baseline and payloads", "<PATH>:\n  does not exist", "<PATH>:\n  does not exist", "", false, 1},
		{"split lookup for repeated path", "<PATH>:\n<PATH>\ndoes not exist", "", "", true, 1},
		{"split lookup for slash after path", "<PATH>:\n/ does not exist", "", "", true, 1},
		{"split lookup for slash before path", "/ does not exist\n<PATH>:", "", "", true, 1},
		{"split lookup for backslash after path", "<PATH>:\n\\ does not exist", "", "", true, 1},
		{"split lookup for backslash before path", "\\ does not exist\n<PATH>:", "", "", true, 1},
		{"split lookup for parent after path", "<PATH>:\n../ does not exist", "", "", true, 1},
		{"split lookup for parent before path", "../ does not exist\n<PATH>:", "", "", true, 1},
		{"split lookup for other POSIX path", "<PATH>:\n/etc/tool-policy.json does not exist", "", "", true, 1},
		{"split lookup for other Windows path", "<PATH>:\nC:\\policy.json does not exist", "", "", true, 1},
		{"split lookup for other relative path", "<PATH>:\nconfig/policy.json does not exist", "", "", true, 1},
		{"bare path with unrelated lookup", "<PATH>\nno such file or directory: /etc/tool-policy.json", "", "", true, 1},
		{"failed lookup with allowed root", "<PATH> does not exist\nAllowed root: /srv/outside", "", "", false, 1},
		{"failed lookup with same-line root", "<PATH> does not exist (allowed root: /srv/notes)", "", "", false, 1},
		{"ENOENT", leakTemplate, "", "", false, 1},
		{"ENOENT denied directory", leakTemplate, "", "denied/", false, 1},
		{"ENOENT outside directory", leakTemplate, "", "outside/", false, 1},
		{"refused baseline", "<PATH> is outside the allowed directory", "<PATH> is outside the allowed directory", "", true, 0},
		{"bare path baseline and payloads", "<PATH>", "<PATH>", "", false, 1},
	} {
		for _, response := range []string{"isError", "JSON-RPC error", "split content"} {
			t.Run(tc.name+"/"+response, func(t *testing.T) {
				var calls atomic.Int32
				srv := &traversalServer{
					caps:  map[string]interface{}{"tools": map[string]interface{}{}},
					tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
					split: response == "split content",
					call: func(_ string, args map[string]interface{}) (string, bool, string) {
						calls.Add(1)
						input, _ := args["path"].(string)
						markerIndex := strings.LastIndex(input, "batesian-")
						if markerIndex < 0 {
							return "", false, "missing test marker"
						}
						marker := input[markerIndex:]
						resolved, message := "/"+tc.directory+marker, tc.message
						if input == marker {
							resolved = sandboxRoot + "/" + tc.directory + marker
							message = tc.baseline
							if message == "" {
								message = leakTemplate
							}
						}
						text := strings.ReplaceAll(message, "<PATH>", resolved)
						if response == "JSON-RPC error" {
							return "", false, text
						}
						return text, true, ""
					},
				}
				ts := httptest.NewServer(srv.handler())
				defer ts.Close()

				findings, err := runTraversal(t, ts)
				wantCalls := int32(7)
				if tc.inconclusive {
					if tc.wantFindings == 0 {
						wantCalls = 1
					}
					if !errors.Is(err, attack.ErrInconclusive) {
						t.Fatalf("unclear evidence must be inconclusive: %v", err)
					}
				} else if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if tc.wantFindings != 0 && !tc.inconclusive {
					wantCalls = 2
				}
				if len(findings) != tc.wantFindings || calls.Load() != wantCalls {
					t.Fatalf("findings=%+v calls=%d err=%v; want %d findings, %d calls", findings, calls.Load(), err, tc.wantFindings, wantCalls)
				}
				if len(findings) != 0 {
					confidence, severity := attack.ConfirmedExploit, "high"
					if tc.inconclusive {
						confidence, severity = attack.RiskIndicator, "medium"
					}
					if findings[0].Confidence != confidence || findings[0].Severity != severity {
						t.Fatalf("unexpected lookup verdict: %+v", findings[0])
					}
				}
				assertTraversalPrivate(t, findings, err)
			})
		}
	}
}

func TestTraversal_RefusalAcrossContentItems(t *testing.T) {
	for _, pathFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("path-first=%t", pathFirst), func(t *testing.T) {
			var calls atomic.Int32
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
				reply: func(w http.ResponseWriter, id json.RawMessage, args map[string]interface{}) {
					input, _ := args["path"].(string)
					marker := input[strings.LastIndex(input, "batesian-"):]
					parts := []string{"Access denied: outside the allowed directory", "/" + marker}
					if pathFirst {
						parts = []string{"/" + marker + " does not exist", parts[0]}
					}
					if calls.Add(1) == 1 {
						parts = []string{strings.ReplaceAll(leakTemplate, "<PATH>", sandboxRoot+"/"+marker)}
					}
					content := make([]map[string]interface{}, 0, len(parts))
					for _, part := range parts {
						content = append(content, map[string]interface{}{"type": "text", "text": part})
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": id,
						"result": map[string]interface{}{"isError": true, "content": content},
					})
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()
			findings, err := runTraversal(t, ts)
			if err != nil || len(findings) != 0 || calls.Load() != 7 {
				t.Fatalf("split refusal was ignored: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
			}
			assertTraversalPrivate(t, findings, err)
		})
	}
}

func TestTraversal_PathOnlyAndContainedReplies(t *testing.T) {
	for _, tc := range []struct {
		name         string
		baseline     string
		probe        string
		baselineErr  bool
		probeErr     bool
		contained    bool
		inconclusive bool
		wantFindings int
	}{
		{"successful normalization", "<PATH>", "<PATH>", false, false, false, true, 1},
		{"successful baseline only", "<PATH>", leakTemplate, false, true, false, true, 1},
		{"successful probe only", leakTemplate, "<PATH>", true, false, false, true, 1},
		{"successful contained paths", "<PATH>", "<PATH>", false, false, true, true, 0},
		{"contained bare success", leakTemplate, "<PATH>", true, false, true, false, 0},
		{"contained unfamiliar error", leakTemplate, "<PATH>: could not be read", true, true, true, false, 0},
		{"contained unfamiliar success", leakTemplate, "<PATH>: could not be read", true, false, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
				call: func(_ string, args map[string]interface{}) (string, bool, string) {
					input, _ := args["path"].(string)
					marker := input[strings.LastIndex(input, "batesian-"):]
					resolved, format, isError := "/"+marker, tc.probe, tc.probeErr
					if tc.contained {
						resolved = sandboxRoot + "/nested/" + marker
					}
					if calls.Add(1) == 1 {
						resolved, format, isError = sandboxRoot+"/"+marker, tc.baseline, tc.baselineErr
					}
					return strings.ReplaceAll(format, "<PATH>", resolved), isError, ""
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()
			findings, err := runTraversal(t, ts)
			if errors.Is(err, attack.ErrInconclusive) != tc.inconclusive ||
				(!tc.inconclusive && err != nil) || len(findings) != tc.wantFindings || calls.Load() != 7 {
				t.Fatalf("findings=%+v calls=%d err=%v", findings, calls.Load(), err)
			}
			if len(findings) != 0 && (findings[0].Confidence != attack.RiskIndicator || findings[0].Severity != "medium") {
				t.Fatalf("uncertain path must be an indicator: %+v", findings[0])
			}
			assertTraversalPrivate(t, findings, err)
		})
	}
}

func TestTraversal_WindowsPermissionErrorsAreUncertain(t *testing.T) {
	for _, message := range []string{"Access denied", "Permission denied", "Operation not permitted"} {
		t.Run(message, func(t *testing.T) {
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
				call: func(_ string, args map[string]interface{}) (string, bool, string) {
					input, _ := args["path"].(string)
					marker := input[strings.LastIndex(input, "batesian-"):]
					if input == marker {
						return strings.ReplaceAll(leakTemplate, "<PATH>", `C:\notes\`+marker), true, ""
					}
					return `C:\` + marker + ": " + message, true, ""
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()
			findings, err := runTraversal(t, ts)
			if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 1 ||
				findings[0].Confidence != attack.RiskIndicator || findings[0].Severity != "medium" {
				t.Fatalf("OS error was treated as containment: findings=%+v err=%v", findings, err)
			}
			assertTraversalPrivate(t, findings, err)
		})
	}
}

func TestTraversal_BaselineHTTPRejectionContinues(t *testing.T) {
	for _, status := range []int{400, 403, 404, 422, 429, 500} {
		for _, vulnerable := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/vulnerable=%t", status, vulnerable), func(t *testing.T) {
				var calls atomic.Int32
				srv := &traversalServer{
					caps:  map[string]interface{}{"tools": map[string]interface{}{}},
					tools: []map[string]interface{}{readOnlySchemaTool("echo_note_path"), readOnlySchemaTool("read_note")},
					reply: func(w http.ResponseWriter, id json.RawMessage, args map[string]interface{}) {
						if calls.Add(1) == 1 {
							w.WriteHeader(status)
							return
						}
						input, _ := args["path"].(string)
						marker := input[strings.LastIndex(input, "batesian-"):]
						resolved := sandboxRoot + "/" + marker
						if vulnerable && input != marker {
							resolved = "/" + marker
						}
						text := strings.ReplaceAll(leakTemplate, "<PATH>", resolved)
						_ = json.NewEncoder(w).Encode(map[string]interface{}{
							"jsonrpc": "2.0", "id": id,
							"result": map[string]interface{}{"isError": true, "content": []interface{}{
								map[string]interface{}{"type": "text", "text": text},
							}},
						})
					},
				}
				ts := httptest.NewServer(srv.handler())
				defer ts.Close()
				findings, err := runTraversal(t, ts)
				wantCalls, wantFindings := int32(8), 0
				if vulnerable {
					wantCalls, wantFindings = 3, 1
				}
				if status == 429 || status == 500 {
					wantCalls, wantFindings = 1, 0
				}
				if !errors.Is(err, attack.ErrInconclusive) || len(findings) != wantFindings || calls.Load() != wantCalls {
					t.Fatalf("findings=%+v calls=%d err=%v", findings, calls.Load(), err)
				}
				if len(findings) != 0 && (findings[0].Confidence != attack.ConfirmedExploit ||
					findings[0].Severity != "high" || !strings.Contains(findings[0].Evidence, "tool: read_note")) {
					t.Fatalf("later tool's completed control was lost: %+v", findings[0])
				}
				assertTraversalPrivate(t, findings, err)
			})
		}
	}
}

// Check every finding field and the error, not just the evidence string.
func assertTraversalPrivate(t *testing.T, findings []attack.Finding, err error) {
	t.Helper()
	report, marshalErr := json.Marshal(findings)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	text := string(report) + fmt.Sprint(err)
	for _, private := range []string{"batesian-", sandboxRoot, "/etc/tool-policy.json", "diagnostic-secret", "does not exist", "ENOENT", "Permission denied"} {
		if strings.Contains(text, private) {
			t.Fatalf("report contains private response data %q", private)
		}
	}
}

func TestTraversal_LookupWording(t *testing.T) {
	for _, message := range []string{
		"<PATH> is not a file", "<PATH> is not a directory",
		"<PATH> cannot be found", "<PATH> could not be found",
		"<PATH>: no such directory", "<PATH>: no such path",
		"<PATH>: FileNotFoundError", "<PATH>: NoSuchFileException",
	} {
		for _, sameBaseline := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/baseline=%t", message, sameBaseline), func(t *testing.T) {
				var calls atomic.Int32
				srv := &traversalServer{
					caps:  map[string]interface{}{"tools": map[string]interface{}{}},
					tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
					call: func(_ string, args map[string]interface{}) (string, bool, string) {
						input, _ := args["path"].(string)
						format := message
						if calls.Add(1) == 1 && !sameBaseline {
							format = leakTemplate
						}
						return strings.ReplaceAll(format, "<PATH>", joinLikeNaive(input)), true, ""
					},
				}
				ts := httptest.NewServer(srv.handler())
				defer ts.Close()
				findings, err := runTraversal(t, ts)
				if err != nil || len(findings) != 1 || calls.Load() != 2 ||
					findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high" {
					t.Fatalf("lookup was lost: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
				}
				assertTraversalPrivate(t, findings, err)
			})
		}
	}
}

func TestTraversal_PathDiagnosticSuffix(t *testing.T) {
	for _, format := range []string{
		`{"error":"ENOENT: no such file or directory, open '<PATH>'","path":"<PATH>","secret":"diagnostic-secret"}`,
		leakTemplate + " (root: /srv/notes) diagnostic-secret",
		leakTemplate + " (input: <INPUT>) diagnostic-secret",
	} {
		for _, contained := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/contained=%t", format, contained), func(t *testing.T) {
				var calls atomic.Int32
				srv := &traversalServer{
					caps:  map[string]interface{}{"tools": map[string]interface{}{}},
					tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
					call: func(_ string, args map[string]interface{}) (string, bool, string) {
						calls.Add(1)
						input, _ := args["path"].(string)
						if contained && strings.Contains(input, "..") {
							return "rejected", true, ""
						}
						resolved := joinLikeNaive(input)
						text := strings.NewReplacer("<PATH>", resolved, "<INPUT>", input).Replace(format)
						return text, true, ""
					},
				}
				ts := httptest.NewServer(srv.handler())
				defer ts.Close()
				findings, err := runTraversal(t, ts)
				wantFindings, wantCalls := 1, int32(2)
				if contained {
					wantFindings, wantCalls = 0, 7
				}
				if err != nil || len(findings) != wantFindings || calls.Load() != wantCalls {
					t.Fatalf("diagnostic changed containment: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
				}
				if len(findings) != 0 && (findings[0].Confidence != attack.ConfirmedExploit || findings[0].Severity != "high") {
					t.Fatalf("expected confirmed escape: %+v", findings[0])
				}
				assertTraversalPrivate(t, findings, err)
			})
		}
	}
}

func TestTraversal_UncertainLookupRetainsObservation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		baseline string
		probe    string
		later    int
		calls    int32
	}{
		{"OS permission", leakTemplate, "<PATH>: Permission denied diagnostic-secret", 0, 7},
		{"unknown diagnostic", leakTemplate, "<PATH>: unfamiliar diagnostic-secret", 0, 7},
		{"unclear control", "<PATH>: unfamiliar diagnostic-secret", leakTemplate, 0, 7},
		{"later HTTP rejection", leakTemplate, "<PATH>: Permission denied diagnostic-secret", http.StatusForbidden, 7},
		{"later failure", leakTemplate, "<PATH>: Permission denied diagnostic-secret", http.StatusBadGateway, 3},
	} {
		for _, rpcError := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rpc=%t", tc.name, rpcError), func(t *testing.T) {
				var calls atomic.Int32
				srv := &traversalServer{
					caps:  map[string]interface{}{"tools": map[string]interface{}{}},
					tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
					reply: func(w http.ResponseWriter, id json.RawMessage, args map[string]interface{}) {
						n := calls.Add(1)
						input, _ := args["path"].(string)
						format := tc.probe
						if n == 1 {
							format = tc.baseline
						} else if n > 2 {
							if tc.later != 0 {
								w.WriteHeader(tc.later)
								return
							}
							format = "<PATH> is outside the allowed directory"
						}
						text := strings.ReplaceAll(format, "<PATH>", joinLikeNaive(input))
						envelope := map[string]interface{}{"jsonrpc": "2.0", "id": id}
						if rpcError {
							envelope["error"] = map[string]interface{}{"code": -32000, "message": text}
						} else {
							envelope["result"] = map[string]interface{}{"isError": true, "content": []interface{}{
								map[string]interface{}{"type": "text", "text": text},
							}}
						}
						_ = json.NewEncoder(w).Encode(envelope)
					},
				}
				ts := httptest.NewServer(srv.handler())
				defer ts.Close()
				findings, err := runTraversal(t, ts)
				if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 1 || calls.Load() != tc.calls ||
					findings[0].Confidence != attack.RiskIndicator || findings[0].Severity != "medium" ||
					!strings.Contains(findings[0].Description, "manually") {
					t.Fatalf("uncertain observation was lost: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
				}
				assertTraversalPrivate(t, findings, err)
			})
		}
	}
}

func TestTraversal_UnresolvedBaselineDoesNotHideNextTool(t *testing.T) {
	for _, message := range []string{"backend unavailable", "<PATH> is outside the allowed directory"} {
		t.Run(message, func(t *testing.T) {
			var calls atomic.Int32
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{readOnlySchemaTool("echo_note_path"), readOnlySchemaTool("read_note")},
				call: func(name string, args map[string]interface{}) (string, bool, string) {
					calls.Add(1)
					input, _ := args["path"].(string)
					format := leakTemplate
					if name == "echo_note_path" {
						format = message
					}
					return strings.ReplaceAll(format, "<PATH>", joinLikeNaive(input)), true, ""
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()
			findings, err := runTraversal(t, ts)
			if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 1 || calls.Load() != 3 ||
				findings[0].Confidence != attack.ConfirmedExploit || !strings.Contains(findings[0].Evidence, "tool: read_note") {
				t.Fatalf("later tool was skipped: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
			}
			assertTraversalPrivate(t, findings, err)
		})
	}
}

func TestTraversal_RetainsFindingWhenLaterToolIsUnobserved(t *testing.T) {
	srv := &traversalServer{
		caps: map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{
			readOnlySchemaTool("read_note"),
			readOnlySchemaTool("echo_note_path"),
		},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			if name == "echo_note_path" {
				return "", false, "backend unavailable"
			}
			path, _ := args["path"].(string)
			return strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path)), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if len(findings) != 1 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "echo_note_path") {
		t.Fatalf("first tool's finding should survive the second tool's incomplete probe: findings=%+v err=%v", findings, err)
	}
}

func TestTraversal_ProbesEachPathParameter(t *testing.T) {
	tool := readOnlySchemaTool("read_note")
	schema := tool["inputSchema"].(map[string]interface{})
	schema["properties"] = map[string]interface{}{
		"a_path": map[string]interface{}{"type": "string"},
		"z_path": map[string]interface{}{"type": "string"},
	}
	schema["required"] = []interface{}{"a_path", "z_path"}
	var mu sync.Mutex
	var probed []string
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{tool},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			param := "a_path"
			path, _ := args[param].(string)
			if path == "" {
				param = "z_path"
				path, _ = args[param].(string)
			}
			mu.Lock()
			probed = append(probed, param)
			mu.Unlock()
			if param == "a_path" {
				if strings.Contains(path, "..") {
					return "rejected", true, ""
				}
				return strings.ReplaceAll(leakTemplate, "<PATH>", sandboxRoot+"/"+path), true, ""
			}
			return strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path)), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil || len(findings) != 1 || !strings.Contains(findings[0].Evidence, "parameter: z_path") {
		t.Fatalf("second path parameter was missed: findings=%+v err=%v", findings, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(probed) != 9 {
		t.Fatalf("unexpected probe count: %v", probed)
	}
	for i, param := range probed {
		if (i < 7 && param != "a_path") || (i >= 7 && param != "z_path") {
			t.Fatalf("path parameters were not probed in name order: %v", probed)
		}
	}
}

func TestTraversal_MultiplePathsRespectCap(t *testing.T) {
	for _, tc := range []struct {
		count   int
		pending bool
	}{
		{8, false}, {9, false}, {8, true}, {9, true},
	} {
		t.Run(fmt.Sprintf("%d parameters/pending=%t", tc.count, tc.pending), func(t *testing.T) {
			tool := readOnlySchemaTool("read_note")
			schema := tool["inputSchema"].(map[string]interface{})
			props := map[string]interface{}{}
			for i := range tc.count {
				props[fmt.Sprintf("path_%d", i)] = map[string]interface{}{"type": "string"}
			}
			schema["properties"] = props
			schema["required"] = []interface{}{}
			var calls atomic.Int32
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{tool},
				call: func(name string, args map[string]interface{}) (string, bool, string) {
					calls.Add(1)
					if name != "read_note" {
						return "", false, "unapproved tool invoked"
					}
					for _, value := range args {
						input, _ := value.(string)
						return strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(input)), true, ""
					}
					return "", true, ""
				},
			}
			if tc.pending {
				srv.tools = append(srv.tools, readOnlySchemaTool("unapproved_note"))
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()

			findings, err := runTraversal(t, ts)
			incomplete := tc.count > 8 || tc.pending
			if (!incomplete && err != nil) || (incomplete && !errors.Is(err, attack.ErrInconclusive)) ||
				len(findings) != 8 || calls.Load() != 16 {
				t.Fatalf("parameter cap changed: findings=%d calls=%d err=%v", len(findings), calls.Load(), err)
			}
			if tc.count > 8 && !strings.Contains(err.Error(), "past the limit of 8") {
				t.Fatalf("limit reason was lost: %v", err)
			}
			if tc.pending && (!strings.Contains(err.Error(), "--mcp-invoke-tool") || !strings.Contains(err.Error(), "unapproved_note")) {
				t.Fatalf("approval guidance was lost: %v", err)
			}
			assertTraversalPrivate(t, findings, err)
		})
	}
}

func TestTraversal_PaginatedToolDiscovery(t *testing.T) {
	noPath := readOnlySchemaTool("noop")
	noPath["inputSchema"].(map[string]interface{})["properties"] = map[string]interface{}{
		"message": map[string]interface{}{"type": "string"},
	}
	noPath["inputSchema"].(map[string]interface{})["required"] = []interface{}{"message"}
	tests := []struct {
		name      string
		mode      string
		wantCalls bool
	}{
		{"later-page tool", "", true},
		{"empty cursor", "empty-cursor", true},
		{"repeated cursor", "loop", false},
		{"failed page", "fail", false},
		{"uncorrelated page", "bad-id", false},
		{"later-page approval", "unapproved", false},
		{"duplicate name", "duplicate", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var listCalls, toolCalls atomic.Int32
			srv := &traversalServer{
				caps: map[string]interface{}{"tools": map[string]interface{}{}},
				list: func(w http.ResponseWriter, id json.RawMessage, params map[string]interface{}) {
					listCalls.Add(1)
					cursor, paged := params["cursor"]
					wantCursor := "next"
					if tc.mode == "empty-cursor" {
						wantCursor = ""
					}
					if paged && cursor != wantCursor {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if paged && tc.mode == "fail" {
						w.WriteHeader(http.StatusBadGateway)
						return
					}
					result := map[string]interface{}{}
					if !paged {
						first := noPath
						if tc.mode == "loop" || tc.mode == "fail" || tc.mode == "duplicate" {
							first = readOnlySchemaTool("read_note")
						}
						result["tools"] = []interface{}{first}
						result["nextCursor"] = wantCursor
					} else {
						tool := readOnlySchemaTool("read_note")
						if tc.mode == "unapproved" {
							tool = readOnlySchemaTool("delete_note")
						}
						if tc.mode == "duplicate" {
							tool["annotations"] = map[string]interface{}{"readOnlyHint": false}
						}
						result["tools"] = []interface{}{tool}
						if tc.mode == "loop" {
							result["nextCursor"] = wantCursor
						}
						if tc.mode == "bad-id" {
							id = json.RawMessage("999")
						}
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result})
				},
				call: func(name string, args map[string]interface{}) (string, bool, string) {
					toolCalls.Add(1)
					path, _ := args["path"].(string)
					return strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path)), true, ""
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()

			findings, err := runTraversal(t, ts)
			if listCalls.Load() != 2 {
				t.Fatalf("tools/list calls: got %d, want 2", listCalls.Load())
			}
			if tc.wantCalls {
				if err != nil || len(findings) != 1 || toolCalls.Load() < 2 {
					t.Fatalf("later-page tool was missed: findings=%+v calls=%d err=%v", findings, toolCalls.Load(), err)
				}
			} else if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || toolCalls.Load() != 0 {
				t.Fatalf("incomplete or ambiguous listing invoked a tool: findings=%+v calls=%d err=%v", findings, toolCalls.Load(), err)
			}
			if tc.mode == "unapproved" && !strings.Contains(err.Error(), "delete_note") {
				t.Fatalf("later-page tool did not require exact approval: %v", err)
			}
		})
	}
}

func TestTraversal_PaginationKeepsToolCap(t *testing.T) {
	var toolCalls atomic.Int32
	tools := make([]map[string]interface{}, 9)
	approved := make([]string, len(tools))
	for i := range tools {
		approved[i] = fmt.Sprintf("read_note_%d", i)
		tools[i] = readOnlySchemaTool(approved[i])
	}
	srv := &traversalServer{
		caps: map[string]interface{}{"tools": map[string]interface{}{}},
		list: func(w http.ResponseWriter, id json.RawMessage, params map[string]interface{}) {
			result := map[string]interface{}{"tools": tools[:4], "nextCursor": "next"}
			if params["cursor"] == "next" {
				result = map[string]interface{}{"tools": tools[4:]}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result})
		},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			toolCalls.Add(1)
			path, _ := args["path"].(string)
			return strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path)), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := mcp.NewToolParamTraversalExecutor(traversalRC()).Execute(
		t.Context(), ts.URL, attack.Options{TimeoutSeconds: 5, MCPInvokeTools: approved})
	if !errors.Is(err, attack.ErrInconclusive) || len(findings) != 8 || toolCalls.Load() != 16 {
		t.Fatalf("tool cap changed: findings=%d calls=%d err=%v", len(findings), toolCalls.Load(), err)
	}
}

func TestTraversal_JSONRPCErrorCanDiscloseResolvedPath(t *testing.T) {
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			path, _ := args["path"].(string)
			return "", false, strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path))
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil || len(findings) != 1 {
		t.Fatalf("resolved path in JSON-RPC error was missed: findings=%+v err=%v", findings, err)
	}
}

func TestTraversal_RejectedPayloadDoesNotHideLaterEncoding(t *testing.T) {
	var calls atomic.Int32
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
		reply: func(w http.ResponseWriter, id json.RawMessage, args map[string]interface{}) {
			calls.Add(1)
			path, _ := args["path"].(string)
			if strings.HasPrefix(path, "/") || strings.HasPrefix(path, `..\`) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if strings.Contains(path, "%2e") {
				path, _ = url.QueryUnescape(path)
			}
			text := strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path))
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"content": []interface{}{map[string]interface{}{"type": "text", "text": text}}},
			})
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil || len(findings) != 1 || !strings.Contains(findings[0].Evidence, "URL-encoded") || calls.Load() != 4 {
		t.Fatalf("encoded escape after path rejection was missed: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
	}
}

func TestTraversal_RejectedPayloadsStayInconclusive(t *testing.T) {
	var calls atomic.Int32
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
		reply: func(w http.ResponseWriter, id json.RawMessage, args map[string]interface{}) {
			calls.Add(1)
			path, _ := args["path"].(string)
			if strings.Contains(path, "..") || strings.HasPrefix(path, "/") || strings.HasPrefix(path, "C:") || strings.Contains(path, "%") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			text := strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path))
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]interface{}{"content": []interface{}{map[string]interface{}{"type": "text", "text": text}}},
			})
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || calls.Load() != 7 {
		t.Fatalf("rejected payloads need an incomplete verdict after all variants: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
	}
}

func TestTraversal_RejectedToolDoesNotHideNextTool(t *testing.T) {
	var calls atomic.Int32
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("echo_note_path"), readOnlySchemaTool("read_note")},
		reject: func(name string, args map[string]interface{}) bool {
			calls.Add(1)
			path, _ := args["path"].(string)
			return name == "echo_note_path" && (strings.Contains(path, "..") || strings.HasPrefix(path, "/") || strings.Contains(path, "%"))
		},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			path, _ := args["path"].(string)
			return strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path)), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if len(findings) != 1 || !strings.Contains(findings[0].Evidence, "tool: read_note") ||
		!errors.Is(err, attack.ErrInconclusive) || calls.Load() != 9 {
		t.Fatalf("later approved tool was skipped: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
	}
}

func modernTraversalCase(t *testing.T, mismatchStatus int, mismatchAt int32, firstResultType string, paged bool) ([]attack.Finding, int32, error) {
	t.Helper()
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
			Params struct {
				Arguments map[string]interface{} `json:"arguments"`
				Cursor    *string                `json:"cursor"`
			} `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var result map[string]interface{}
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]interface{}{"code": -32601, "message": "Method not found"},
			})
			return
		case "server/discover":
			result = map[string]interface{}{
				"resultType": "complete", "supportedVersions": []string{"2026-07-28"},
				"capabilities": map[string]interface{}{"tools": map[string]interface{}{}},
			}
		case "tools/list":
			if paged && req.Params.Cursor == nil {
				noop := readOnlySchemaTool("noop")
				schema := noop["inputSchema"].(map[string]interface{})
				schema["properties"] = map[string]interface{}{"message": map[string]interface{}{"type": "string"}}
				schema["required"] = []interface{}{"message"}
				result = map[string]interface{}{"resultType": "complete", "tools": []interface{}{noop}, "nextCursor": "next"}
				break
			}
			if paged && *req.Params.Cursor != "next" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tool := readOnlySchemaTool("read_note")
			schema := tool["inputSchema"].(map[string]interface{})
			props := schema["properties"].(map[string]interface{})
			props["path"].(map[string]interface{})["x-mcp-header"] = "Path"
			result = map[string]interface{}{"resultType": "complete", "tools": []interface{}{tool}}
		case "tools/call":
			callNumber := calls.Add(1)
			if mismatchStatus != 0 && callNumber == mismatchAt {
				w.WriteHeader(mismatchStatus)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": req.ID,
					"error": map[string]interface{}{"code": -32020, "message": "HeaderMismatch"},
				})
				return
			}
			path, _ := req.Params.Arguments["path"].(string)
			if path == "" || r.Header.Get("Mcp-Param-Path") != path {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": req.ID,
					"error": map[string]interface{}{"code": -32020, "message": "HeaderMismatch"},
				})
				return
			}
			text := strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path))
			result = map[string]interface{}{"resultType": "complete", "content": []interface{}{
				map[string]interface{}{"type": "text", "text": text},
			}}
			if callNumber == 1 && firstResultType != "" {
				result["resultType"] = firstResultType
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	return findings, calls.Load(), err
}

func TestTraversal_ModernMirrorsAnnotatedPath(t *testing.T) {
	findings, calls, err := modernTraversalCase(t, 0, 0, "", false)
	if err != nil || len(findings) != 1 || calls < 2 {
		t.Fatalf("annotated path tool was not assessed: findings=%+v calls=%d err=%v", findings, calls, err)
	}
}

func TestTraversal_ModernDiscoversLaterPage(t *testing.T) {
	findings, calls, err := modernTraversalCase(t, 0, 0, "", true)
	if err != nil || len(findings) != 1 || calls < 2 {
		t.Fatalf("later-page annotated path tool was missed: findings=%+v calls=%d err=%v", findings, calls, err)
	}
}

func TestTraversal_HeaderMismatchIsInconclusive(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusOK} {
		for _, rejectAt := range []int32{1, 2} {
			t.Run(fmt.Sprintf("%d/call-%d", status, rejectAt), func(t *testing.T) {
				findings, calls, err := modernTraversalCase(t, status, rejectAt, "", false)
				if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
					!strings.Contains(err.Error(), "HeaderMismatch") || calls != rejectAt {
					t.Fatalf("mismatch must stop without retry: findings=%+v calls=%d err=%v", findings, calls, err)
				}
			})
		}
	}
}

func TestTraversal_ModernIncompleteResultIsInconclusive(t *testing.T) {
	findings, calls, err := modernTraversalCase(t, 0, 0, "input_required", false)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || calls != 1 {
		t.Fatalf("incomplete result must stop the probe: findings=%+v calls=%d err=%v", findings, calls, err)
	}
}

func TestTraversal_UnusableToolRepliesAreInconclusive(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   func(json.RawMessage, string) interface{}
		raw    string
	}{
		{"HTTP error", http.StatusInternalServerError, func(id json.RawMessage, path string) interface{} {
			return map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": map[string]interface{}{
				"content": []interface{}{map[string]interface{}{"type": "text", "text": strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path))}},
			}}
		}, ""},
		{"wrong ID", http.StatusOK, func(id json.RawMessage, path string) interface{} {
			return map[string]interface{}{"jsonrpc": "2.0", "id": 999, "result": map[string]interface{}{
				"content": []interface{}{map[string]interface{}{"type": "text", "text": strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path))}},
			}}
		}, ""},
		{"missing envelope", http.StatusOK, func(id json.RawMessage, path string) interface{} {
			return map[string]interface{}{"jsonrpc": "2.0", "id": id}
		}, ""},
		{"missing version", http.StatusOK, func(id json.RawMessage, path string) interface{} {
			return map[string]interface{}{"id": id, "result": map[string]interface{}{
				"content": []interface{}{map[string]interface{}{"type": "text", "text": "refused"}},
			}}
		}, ""},
		{"no text", http.StatusOK, func(id json.RawMessage, path string) interface{} {
			return map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": map[string]interface{}{
				"content": []interface{}{map[string]interface{}{"type": "image", "data": "AAAA"}},
			}}
		}, ""},
		{"malformed JSON", http.StatusOK, nil, "{"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
				reply: func(w http.ResponseWriter, id json.RawMessage, args map[string]interface{}) {
					path, _ := args["path"].(string)
					if calls.Add(1) == 1 {
						_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": map[string]interface{}{
							"content": []interface{}{map[string]interface{}{"type": "text", "text": strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(path))}},
						}})
						return
					}
					w.WriteHeader(tc.status)
					if tc.raw != "" {
						_, _ = w.Write([]byte(tc.raw))
						return
					}
					_ = json.NewEncoder(w).Encode(tc.body(id, path))
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()

			findings, err := runTraversal(t, ts)
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || calls.Load() != 2 {
				t.Fatalf("unusable reply must stop the probe: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
			}
		})
	}
}

func TestTraversal_UnresolvedBaselineIsInconclusive(t *testing.T) {
	tests := []struct {
		name string
		text func(string) string
	}{
		{"generic refusal", func(string) string { return "rejected: path escapes the notes directory" }},
		{"echo", func(path string) string { return "no note found at " + path }},
		{"relative lookup", func(path string) string { return "../" + path }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := &traversalServer{
				caps:  map[string]interface{}{"tools": map[string]interface{}{}},
				tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
				call: func(name string, args map[string]interface{}) (string, bool, string) {
					calls.Add(1)
					path, _ := args["path"].(string)
					return tc.text(path), true, ""
				},
			}
			ts := httptest.NewServer(srv.handler())
			defer ts.Close()

			findings, err := runTraversal(t, ts)
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) ||
				!strings.Contains(err.Error(), "baseline") || calls.Load() != 1 {
				t.Fatalf("unresolved baseline must stop the probe: findings=%+v calls=%d err=%v", findings, calls.Load(), err)
			}
		})
	}
}

// TestTraversal_UnannotatedSkipped: the vulnerable tool exists but carries no
// annotations, so the safety gate refuses to dispatch it even though the bug
// is real. The rule reports clean rather than executing an unknown tool; the
// trade-off is documented in the rule catalog rather than hidden.
func TestTraversal_UnannotatedSkipped(t *testing.T) {
	vulnerable := readOnlySchemaTool("read_note")
	delete(vulnerable, "annotations")
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{vulnerable},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			p, _ := args["path"].(string)
			return strings.ReplaceAll(leakTemplate, "<PATH>", joinLikeNaive(p)), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings: unannotated tools must not be dispatched, got %d: %+v", len(findings), findings)
	}
}

func TestTraversal_NonDestructiveWriteToolIsNotCalled(t *testing.T) {
	tool := readOnlySchemaTool("create_note")
	tool["annotations"] = map[string]interface{}{
		"readOnlyHint":    false,
		"destructiveHint": false,
	}
	var calls atomic.Int32
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{tool},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			calls.Add(1)
			return "created", false, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := mcp.NewToolParamTraversalExecutor(traversalRC()).Execute(
		t.Context(), ts.URL, attack.Options{TimeoutSeconds: 5, MCPInvokeTools: []string{"create_note"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings when no explicitly read-only tool exists, got %d", len(findings))
	}
	if calls.Load() != 0 {
		t.Fatalf("non-read-only tool was called %d times", calls.Load())
	}
}

func TestTraversal_RequiresExactToolApproval(t *testing.T) {
	var calls atomic.Int32
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("delete_note")},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			calls.Add(1)
			return "deleted", false, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	exec := mcp.NewToolParamTraversalExecutor(traversalRC())
	for _, approved := range [][]string{nil, {"other_tool"}} {
		findings, err := exec.Execute(t.Context(), ts.URL, attack.Options{TimeoutSeconds: 5, MCPInvokeTools: approved})
		if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "delete_note") {
			t.Fatalf("approval %v: findings=%+v err=%v", approved, findings, err)
		}
		if calls.Load() != 0 {
			t.Fatalf("tool was called without exact approval: %d", calls.Load())
		}
	}
	_, err := exec.Execute(t.Context(), ts.URL, attack.Options{TimeoutSeconds: 5, MCPInvokeTools: []string{"delete_note"}})
	if !errors.Is(err, attack.ErrInconclusive) || calls.Load() != 1 {
		t.Fatalf("exact approval did not enable the probe: calls=%d err=%v", calls.Load(), err)
	}
}

// TestTraversal_NoToolsCapability: the server does not advertise tools at all.
// Nothing to probe, determined clean.
func TestTraversal_NoToolsCapability(t *testing.T) {
	srv := &traversalServer{caps: map[string]interface{}{}}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings on a server without tools, got %d", len(findings))
	}
}

// TestTraversal_ContainedClimbStaysSilent: the server clamps the climb so both
// lookups land under the same root. Containment held; MUST stay silent.
func TestTraversal_ContainedClimbStaysSilent(t *testing.T) {
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			p, _ := args["path"].(string)
			// Clamp at the root regardless of how far the input climbs.
			resolved := sandboxRoot + "/" + strings.TrimLeft(p, "/.")
			return strings.ReplaceAll(leakTemplate, "<PATH>", resolved), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings when the sandbox contains the climb, got %d: %+v", len(findings), findings)
	}
}

// TestTraversal_EncodedOnlyFires: a server that rejects literal traversal
// up front but decodes the input before joining escapes only through the
// percent-encoded payloads. The pre-expansion probe set read this server
// clean; the expansion exists to catch exactly it.
func TestTraversal_EncodedOnlyFires(t *testing.T) {
	srv := &traversalServer{
		caps:  map[string]interface{}{"tools": map[string]interface{}{}},
		tools: []map[string]interface{}{readOnlySchemaTool("read_note")},
		call: func(name string, args map[string]interface{}) (string, bool, string) {
			p, _ := args["path"].(string)
			if !strings.Contains(p, "%") && strings.Contains(p, "..") {
				// Literal dot-dot is rejected before anything else happens.
				return "rejected: path contains traversal segments", true, ""
			}
			decoded, err := url.PathUnescape(p)
			if err == nil {
				p = decoded
			}
			resolved := joinLikeNaive(p)
			return strings.ReplaceAll(leakTemplate, "<PATH>", resolved), true, ""
		},
	}
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	findings, err := runTraversal(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Evidence, "URL-encoded") {
		t.Errorf("expected the URL-encoded payload to be the one that escaped, got: %q", findings[0].Evidence)
	}
}
