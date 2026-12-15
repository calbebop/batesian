package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2agrpc/v1"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/calbebop/batesian/internal/attack"
	attacka2a "github.com/calbebop/batesian/internal/attack/a2a"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestExtensionDowngradeRESTBindings(t *testing.T) {
	for _, tc := range []struct {
		name, mode, version string
		finding             bool
		incomplete          bool
	}{
		{"fail open", "open", "1.0", true, false},
		{"tenant principal", "principal", "1.0", true, false},
		{"v0.3 fail open", "open", "0.3.0", true, false},
		{"enforced", "closed", "1.0", false, false},
		{"generic rejection", "generic", "1.0", false, true},
		{"stale task", "stale", "1.0", false, true},
		{"correlated message", "message", "1.0", true, false},
		{"stale message", "message-stale", "1.0", false, true},
		{"v0.3 correlated message", "message", "0.3.0", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			tasks := map[string]string{}
			sendPath, taskPath := "/api/message:send", "/api/tasks/task-ext"
			if tc.version == "0.3.0" {
				sendPath, taskPath = "/api/v1/message:send", "/api/v1/tasks/task-ext"
			}
			var base string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/agent-card.json":
					iface := map[string]interface{}{
						"protocolBinding": "HTTP+JSON", "protocolVersion": tc.version, "url": base + "/api",
					}
					if tc.version == "1.0" {
						iface["tenant"] = "route-a"
					} else {
						delete(iface, "protocolBinding")
						iface["transport"] = "HTTP+JSON"
					}
					card := map[string]interface{}{
						"name": "extension-rest", "capabilities": map[string]interface{}{
							"extensions": []interface{}{map[string]interface{}{"uri": reqExtURI, "required": true}},
						},
					}
					if tc.version == "1.0" {
						card["supportedInterfaces"] = []interface{}{iface}
					} else {
						card["additionalInterfaces"] = []interface{}{iface}
					}
					writeJSON(w, card)
				case "/api/message:send", "/api/v1/message:send":
					if r.URL.Path != sendPath || r.Method != http.MethodPost ||
						(tc.mode == "principal" && r.Header.Get("X-Scan-Principal") != "allowed") ||
						(tc.version == "1.0" && r.Header.Get("A2A-Version") != "1.0") ||
						(tc.version == "0.3.0" && r.Header.Get("A2A-Version") != "") {
						http.Error(w, "bad route", http.StatusBadRequest)
						return
					}
					var request struct {
						Tenant  string `json:"tenant"`
						Message struct {
							Parts []struct {
								Text string `json:"text"`
							} `json:"parts"`
							Content []struct {
								Text string `json:"text"`
							} `json:"content"`
						} `json:"message"`
					}
					if json.NewDecoder(r.Body).Decode(&request) != nil ||
						(tc.version == "1.0" && request.Tenant != "route-a") ||
						(tc.version == "1.0" && len(request.Message.Parts) != 1) ||
						(tc.version == "0.3.0" && len(request.Message.Content) != 1) {
						http.Error(w, "missing tenant or message", http.StatusBadRequest)
						return
					}
					active := strings.Contains(r.Header.Get("A2A-Extensions"), reqExtURI) &&
						strings.Contains(r.Header.Get("X-A2A-Extensions"), reqExtURI)
					if !active && tc.mode == "closed" {
						w.WriteHeader(http.StatusBadRequest)
						writeJSON(w, map[string]interface{}{"error": map[string]interface{}{
							"details": []interface{}{map[string]string{
								"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "EXTENSION_SUPPORT_REQUIRED", "domain": "a2a-protocol.org",
							}},
						}})
						return
					}
					if !active && tc.mode == "generic" {
						http.Error(w, "bad request", http.StatusBadRequest)
						return
					}
					marker := ""
					if tc.version == "1.0" {
						marker = request.Message.Parts[0].Text
					} else {
						marker = request.Message.Content[0].Text
					}
					if strings.HasPrefix(tc.mode, "message") {
						if tc.mode == "message-stale" && !active {
							marker = "old request"
						}
						reply := map[string]interface{}{"messageId": "reply-ext", "contextId": "ctx-ext", "role": "ROLE_AGENT"}
						if tc.version == "1.0" {
							reply["parts"] = []interface{}{map[string]string{"text": marker}}
						} else {
							reply["content"] = []interface{}{map[string]string{"text": marker}}
						}
						writeJSON(w, map[string]interface{}{"message": reply})
						return
					}
					if !active && tc.mode == "stale" {
						marker = "old request"
					}
					mu.Lock()
					tasks["task-ext"] = marker
					mu.Unlock()
					task := map[string]interface{}{"kind": "task", "id": "task-ext", "contextId": "ctx-ext",
						"status": map[string]string{"state": "working"}}
					if tc.version == "0.3.0" {
						writeJSON(w, map[string]interface{}{"task": task})
					} else {
						writeJSON(w, task)
					}
				case "/api/tasks/task-ext", "/api/v1/tasks/task-ext":
					if r.URL.Path != taskPath || r.Method != http.MethodGet ||
						(tc.mode == "principal" && r.Header.Get("X-Scan-Principal") != "allowed") ||
						(tc.version == "1.0" && r.URL.Query().Get("tenant") != "route-a") {
						http.Error(w, "missing tenant", http.StatusBadRequest)
						return
					}
					mu.Lock()
					marker := tasks["task-ext"]
					mu.Unlock()
					writeJSON(w, map[string]interface{}{"kind": "task", "id": "task-ext", "contextId": "ctx-ext",
						"status":  map[string]string{"state": "working"},
						"history": []interface{}{map[string]interface{}{"parts": []interface{}{map[string]string{"text": marker}}}},
					})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			base = server.URL
			opts := attack.Options{TimeoutSeconds: 5}
			if tc.mode == "principal" {
				opts.Principals = []attack.Principal{{Tenant: "route-a", Headers: map[string]string{
					"X-Scan-Principal": "allowed", "A2A-Extensions": reqExtURI,
					"X-A2A-Extensions": reqExtURI,
				}}}
			}
			findings, err := attacka2a.NewExtensionDowngradeExecutor(testRuleCtx()).Execute(t.Context(), base, opts)
			if (len(findings) == 1) != tc.finding || errors.Is(err, attack.ErrInconclusive) != tc.incomplete {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			binding := "http+json:1.0:scoped"
			if tc.version == "0.3.0" {
				binding = "http+json:0.3.0"
			}
			if tc.finding && (!strings.Contains(findings[0].Evidence, binding) ||
				findings[0].FingerprintKey != binding+":omission-1") {
				t.Fatalf("wrong binding finding: %+v", findings[0])
			}
		})
	}
}

type extensionGRPCFixture struct {
	a2asrv.RequestHandler
	mu    sync.Mutex
	tasks map[a2a.TaskID]*a2a.Task
	mode  string
}

func (f *extensionGRPCFixture) SendMessage(ctx context.Context, req *a2a.SendMessageRequest) (a2a.SendMessageResult, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	active := strings.Contains(strings.Join(md.Get("a2a-extensions"), ","), reqExtURI)
	if !active && f.mode == "closed" {
		st, _ := status.New(codes.FailedPrecondition, "required extension missing").WithDetails(
			&errdetails.ErrorInfo{Reason: "EXTENSION_SUPPORT_REQUIRED", Domain: "a2a-protocol.org"})
		return nil, st.Err()
	}
	if !active && f.mode == "generic" {
		return nil, status.Error(codes.FailedPrecondition, "missing extension")
	}
	if req == nil || req.Message == nil || len(req.Message.Parts) == 0 || req.Tenant != "route-a" {
		return nil, a2a.ErrInvalidParams
	}
	if strings.HasPrefix(f.mode, "message") {
		marker := req.Message.Parts[0].Text()
		if f.mode == "message-stale" && !active {
			marker = "old request"
		}
		return a2a.NewMessage(a2a.MessageRoleAgent, a2a.NewTextPart(marker)), nil
	}
	task := a2a.NewSubmittedTask(req.Message, req.Message)
	if !active && f.mode == "stale" {
		task.History[0].Parts[0] = a2a.NewTextPart("old request")
	}
	f.mu.Lock()
	f.tasks[task.ID] = task
	f.mu.Unlock()
	return task, nil
}

func (f *extensionGRPCFixture) GetTask(_ context.Context, req *a2a.GetTaskRequest) (*a2a.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if req == nil || req.Tenant != "route-a" || f.tasks[req.ID] == nil {
		return nil, a2a.ErrTaskNotFound
	}
	return f.tasks[req.ID], nil
}

func TestExtensionDowngradeGRPCBindings(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		finding    bool
		incomplete bool
	}{
		{"open", true, false},
		{"injected header", true, false},
		{"closed", false, false},
		{"generic", false, true},
		{"stale", false, true},
		{"message", true, false},
		{"message-stale", false, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			fixture := &extensionGRPCFixture{tasks: make(map[a2a.TaskID]*a2a.Task), mode: tc.mode}
			grpcServer := grpc.NewServer()
			a2agrpc.NewHandler(fixture).RegisterWith(grpcServer)
			go func() { _ = grpcServer.Serve(listener) }()
			defer func() { grpcServer.Stop(); _ = listener.Close() }()
			cardServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/agent-card.json" {
					http.NotFound(w, r)
					return
				}
				writeJSON(w, map[string]interface{}{
					"name": "extension-grpc", "capabilities": map[string]interface{}{
						"extensions": []interface{}{map[string]interface{}{"uri": reqExtURI, "required": true}},
					},
					"supportedInterfaces": []interface{}{map[string]interface{}{
						"protocolBinding": "GRPC", "protocolVersion": "1.0", "url": "http://" + listener.Addr().String(), "tenant": "route-a",
					}},
				})
			}))
			defer cardServer.Close()
			opts := attack.Options{TimeoutSeconds: 5, A2AGRPCTarget: "grpc://" + listener.Addr().String()}
			if tc.mode == "injected header" {
				opts.Principals = []attack.Principal{{Tenant: "route-a", Headers: map[string]string{
					"A2A-Extensions": reqExtURI, "X-A2A-Extensions": reqExtURI,
				}}}
			}
			findings, err := attacka2a.NewExtensionDowngradeExecutor(testRuleCtx()).Execute(t.Context(), cardServer.URL, opts)
			if (len(findings) == 1) != tc.finding || errors.Is(err, attack.ErrInconclusive) != tc.incomplete {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			if tc.finding && (!strings.Contains(findings[0].Evidence, "grpc:1.0:scoped") ||
				findings[0].FingerprintKey != "grpc:1.0:scoped:omission-1") {
				t.Fatalf("wrong binding finding: %+v", findings[0])
			}
		})
	}
}
