package a2a_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"iter"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2agrpc/v1"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/calbebop/batesian/internal/attack"
	attacka2a "github.com/calbebop/batesian/internal/attack/a2a"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

type grpcTaskFixture struct {
	a2asrv.RequestHandler
	mu                        sync.Mutex
	tasks                     map[a2a.TaskID]*a2a.Task
	pushConfigs               map[a2a.TaskID]map[string]*a2a.PushConfig
	pushCallbackPrivate       []string
	updates                   map[a2a.TaskID]*grpcFixtureUpdate
	mode                      string
	scoped                    bool
	routed                    bool
	calls                     int
	listCalls, subscribeCalls int
}

type grpcFixtureUpdate struct {
	marker string
	ready  chan struct{}
	sent   bool
}

func (f *grpcTaskFixture) SendMessage(ctx context.Context, req *a2a.SendMessageRequest) (a2a.SendMessageResult, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	who := grpcFixturePrincipal(ctx)
	if who == "" || f.mode == "reader-invalid" && who == "B" {
		return nil, a2a.ErrUnauthenticated
	}
	if req == nil || !f.validTenant(req.Tenant, who) || req.Message == nil || len(req.Message.Parts) == 0 {
		return nil, a2a.ErrInvalidParams
	}
	if strings.HasPrefix(f.mode, "push-callback-") && req.Message.TaskID != "" {
		f.mu.Lock()
		task := f.tasks[req.Message.TaskID]
		var configs []a2a.PushConfig
		for _, config := range f.pushConfigs[req.Message.TaskID] {
			configs = append(configs, *config)
		}
		f.mu.Unlock()
		if task == nil || req.Message.ContextID != task.ContextID {
			return nil, a2a.ErrTaskNotFound
		}
		for _, config := range configs {
			control := strings.HasPrefix(config.ID, "control-")
			if f.mode == "push-callback-no-control" && control ||
				(f.mode == "push-callback-no-probe" || f.mode == "push-callback-masked-no-probe") && !control {
				continue
			}
			body := map[string]any{"statusUpdate": map[string]string{"taskId": string(task.ID)}}
			if f.mode == "push-callback-wrong-task" {
				body = map[string]any{"statusUpdate": map[string]string{"taskId": "unrelated-task"}}
			}
			payload, _ := json.Marshal(body)
			request, err := http.NewRequest(http.MethodPost, config.URL, strings.NewReader(string(payload)))
			if err != nil {
				return nil, err
			}
			request.Header.Set("Content-Type", "application/json")
			if config.Auth != nil {
				switch f.mode {
				case "push-callback-secure", "push-callback-withheld-secure", "push-callback-masked-secure",
					"push-callback-no-auth-secure":
					request.Header.Set("Authorization", "Bearer "+config.Auth.Credentials)
				case "push-callback-wrong":
					request.Header.Set("Authorization", "Bearer wrong-credential")
				}
			}
			response, err := (&http.Client{Timeout: 2 * time.Second}).Do(request)
			if err != nil {
				return nil, err
			}
			_ = response.Body.Close()
		}
		copy := *task
		return &copy, nil
	}
	if strings.HasPrefix(f.mode, "subscribe-later-") && req.Message.TaskID != "" {
		f.mu.Lock()
		defer f.mu.Unlock()
		task := f.tasks[req.Message.TaskID]
		update := f.updates[req.Message.TaskID]
		if task == nil || update == nil || update.sent || req.Message.ContextID != task.ContextID ||
			f.mode == "subscribe-later-update-denied" {
			return nil, a2a.ErrTaskNotFound
		}
		owner := "A"
		if strings.Contains(task.History[0].Parts[0].Text(), "reader") {
			owner = "B"
		}
		if who != owner || !f.validTenant(req.Tenant, owner) {
			return nil, a2a.ErrTaskNotFound
		}
		update.marker = req.Message.Parts[0].Text()
		update.sent = true
		close(update.ready)
		copy := *task
		return &copy, nil
	}
	task := a2a.NewSubmittedTask(req.Message, req.Message)
	f.mu.Lock()
	f.tasks[task.ID] = task
	if strings.HasPrefix(f.mode, "subscribe-later-") {
		f.updates[task.ID] = &grpcFixtureUpdate{ready: make(chan struct{})}
	}
	f.mu.Unlock()
	return task, nil
}

func (f *grpcTaskFixture) GetTask(ctx context.Context, req *a2a.GetTaskRequest) (*a2a.Task, error) {
	if req == nil {
		return nil, a2a.ErrInvalidParams
	}
	who := grpcFixturePrincipal(ctx)
	f.mu.Lock()
	f.calls++
	task := f.tasks[req.ID]
	f.mu.Unlock()
	if task == nil {
		return nil, a2a.ErrTaskNotFound
	}
	if f.mode == "unsupported" {
		return nil, a2a.ErrUnsupportedOperation
	}
	owner := "A"
	if strings.Contains(task.History[0].Parts[0].Text(), "reader") {
		owner = "B"
	}
	if !f.validTenant(req.Tenant, owner) {
		return nil, a2a.ErrInvalidParams
	}
	publicTask := f.mode == "public" || f.mode == "push-public" || strings.HasPrefix(f.mode, "reader-public") && owner == "B"
	if who == "" && !publicTask {
		return nil, a2a.ErrUnauthenticated
	}
	crossAllowed := f.mode == "vulnerable" || f.mode == "tls-vulnerable" || f.mode == "wrong-task" ||
		f.mode == "reader-to-owner" && who == "B" && owner == "A" ||
		f.mode == "owner-to-reader" && who == "A" && owner == "B" ||
		strings.HasPrefix(f.mode, "reader-public") && (owner == "B" || f.mode == "reader-public-forward-leak")
	if who != "" && who != owner && !crossAllowed {
		return nil, a2a.ErrTaskNotFound
	}
	copy := *task
	if f.mode == "wrong-task" && who == "B" && owner == "A" {
		copy.ID = "wrong-task-id"
	}
	if f.mode == "redacted-owner" && who == "A" && owner == "A" {
		copy.History = []*a2a.Message{a2a.NewMessage(a2a.MessageRoleUser, a2a.NewTextPart("redacted"))}
	}
	if f.mode == "push-callback-no-task-marker" {
		copy.History = nil
	}
	return &copy, nil
}

func (f *grpcTaskFixture) ListTasks(ctx context.Context, req *a2a.ListTasksRequest) (*a2a.ListTasksResponse, error) {
	if req == nil || !f.validListTenant(req.Tenant) {
		return nil, a2a.ErrInvalidParams
	}
	f.mu.Lock()
	f.calls++
	f.listCalls++
	defer f.mu.Unlock()
	if !strings.HasPrefix(f.mode, "list-") {
		return nil, a2a.ErrMethodNotFound
	}
	who := grpcFixturePrincipal(ctx)
	if who == "" && f.mode != "list-public" && f.mode != "list-anon-id-only" {
		return nil, a2a.ErrUnauthenticated
	}
	if f.mode == "list-timeout" && who == "B" {
		f.mu.Unlock()
		<-ctx.Done()
		f.mu.Lock()
		return nil, ctx.Err()
	}
	if f.mode == "list-page-cap" && who == "B" {
		return &a2a.ListTasksResponse{Tasks: []*a2a.Task{}, NextPageToken: req.PageToken + "x"}, nil
	}
	if f.mode == "list-page-two" && who == "B" && req.PageToken == "" {
		return &a2a.ListTasksResponse{Tasks: []*a2a.Task{}, NextPageToken: "next"}, nil
	}
	var tasks []*a2a.Task
	for _, task := range f.tasks {
		owner := "A"
		if strings.Contains(task.History[0].Parts[0].Text(), "reader") {
			owner = "B"
		}
		if f.routed && req.Tenant != owner {
			continue
		}
		visible := who == owner || f.mode == "list-public" || f.mode == "list-anon-id-only" && who == "" ||
			who == "B" && owner == "A" && (f.mode == "list-leak" || f.mode == "list-page-two" ||
				f.mode == "list-no-marker" || f.mode == "list-wrong-id" || f.mode == "list-anon-id-only")
		if !visible {
			continue
		}
		copy := *task
		if who == "" && f.mode == "list-anon-id-only" {
			copy.History = nil
		}
		if who == "B" && owner == "A" {
			if f.mode == "list-no-marker" {
				copy.History = nil
			}
			if f.mode == "list-wrong-id" {
				copy.ID = "other-task"
			}
		}
		tasks = append(tasks, &copy)
	}
	return &a2a.ListTasksResponse{Tasks: tasks, TotalSize: len(tasks), PageSize: req.PageSize}, nil
}

func (f *grpcTaskFixture) SubscribeToTask(ctx context.Context, req *a2a.SubscribeToTaskRequest) iter.Seq2[a2a.Event, error] {
	return func(yield func(a2a.Event, error) bool) {
		if req == nil {
			yield(nil, a2a.ErrInvalidParams)
			return
		}
		f.mu.Lock()
		f.calls++
		f.subscribeCalls++
		task := f.tasks[req.ID]
		f.mu.Unlock()
		if !strings.HasPrefix(f.mode, "subscribe-") {
			yield(nil, a2a.ErrMethodNotFound)
			return
		}
		if task == nil {
			yield(nil, a2a.ErrTaskNotFound)
			return
		}
		if f.mode == "subscribe-terminal" {
			yield(nil, a2a.ErrUnsupportedOperation)
			return
		}
		who := grpcFixturePrincipal(ctx)
		owner := "A"
		if strings.Contains(task.History[0].Parts[0].Text(), "reader") {
			owner = "B"
		}
		if !f.validTenant(req.Tenant, owner) {
			yield(nil, a2a.ErrInvalidParams)
			return
		}
		if who == "" && f.mode != "subscribe-public" {
			yield(nil, a2a.ErrUnauthenticated)
			return
		}
		later := strings.HasPrefix(f.mode, "subscribe-later-")
		crossSample := who == "B" && owner == "A" &&
			(f.mode == "subscribe-timeout" || f.mode == "subscribe-wrong-id" || f.mode == "subscribe-no-marker")
		if who != "" && who != owner && f.mode != "subscribe-leak" && !crossSample && !later {
			yield(nil, a2a.ErrTaskNotFound)
			return
		}
		if f.mode == "subscribe-timeout" && who == "B" && owner == "A" {
			<-ctx.Done()
			yield(nil, ctx.Err())
			return
		}
		copy := *task
		if crossSample && f.mode == "subscribe-wrong-id" {
			copy.ID = "other-task"
		}
		if crossSample && f.mode == "subscribe-no-marker" {
			copy.History = nil
		}
		if later && who != owner {
			copy.History = nil
		}
		if f.mode == "subscribe-terminal-event" {
			copy.Status = a2a.TaskStatus{State: a2a.TaskStateCompleted}
		}
		if !yield(&copy, nil) || !later {
			return
		}
		f.mu.Lock()
		update := f.updates[req.ID]
		f.mu.Unlock()
		if update == nil {
			return
		}
		select {
		case <-update.ready:
		case <-ctx.Done():
			return
		}
		f.mu.Lock()
		marker := update.marker
		f.mu.Unlock()
		ownerSuppressed := f.mode == "subscribe-later-no-owner-update" && who == owner
		crossSuppressed := f.mode == "subscribe-later-no-cross-update" && who != owner
		if ownerSuppressed || crossSuppressed {
			return
		}
		updateID, contextID := task.ID, task.ContextID
		if f.mode == "subscribe-later-wrong-task" && who != owner {
			updateID = "unrelated-task"
		}
		if f.mode == "subscribe-later-wrong-context" && who != owner {
			contextID = "unrelated-context"
		}
		if f.mode == "subscribe-later-flood" && who != owner {
			for i := 0; i < 40; i++ {
				unrelated := &a2a.TaskStatusUpdateEvent{TaskID: task.ID, ContextID: task.ContextID,
					Status: a2a.TaskStatus{State: a2a.TaskStateWorking,
						Message: a2a.NewMessage(a2a.MessageRoleAgent, a2a.NewTextPart("unrelated update"))}}
				if !yield(unrelated, nil) {
					return
				}
			}
		}
		status := &a2a.TaskStatusUpdateEvent{TaskID: updateID, ContextID: contextID,
			Status: a2a.TaskStatus{State: a2a.TaskStateWorking,
				Message: a2a.NewMessage(a2a.MessageRoleAgent, a2a.NewTextPart(marker))}}
		yield(status, nil)
	}
}

func (f *grpcTaskFixture) routeTenant() string {
	if f.scoped {
		return "route-a"
	}
	return ""
}

func (f *grpcTaskFixture) validTenant(tenant, owner string) bool {
	if f.routed {
		return tenant == owner
	}
	return tenant == f.routeTenant()
}

func (f *grpcTaskFixture) validListTenant(tenant string) bool {
	if f.routed {
		return tenant == "A" || tenant == "B"
	}
	return tenant == f.routeTenant()
}

func grpcFixturePrincipal(ctx context.Context) string {
	md, _ := metadata.FromIncomingContext(ctx)
	if versions := md.Get("a2a-version"); len(versions) != 1 || versions[0] != "1.0" {
		return ""
	}
	switch strings.ToLower(strings.Join(md.Get("authorization"), "")) {
	case "bearer token-a":
		return "A"
	case "bearer token-b":
		return "B"
	default:
		switch strings.Join(md.Get("x-tenant-id"), "") {
		case "A":
			return "A"
		case "B":
			return "B"
		default:
			return ""
		}
	}
}

func newGRPCTaskFixture(t *testing.T, mode string) (string, string, *grpcTaskFixture, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	behavior := strings.TrimPrefix(strings.TrimPrefix(mode, "scoped-"), "routed-")
	switch mode {
	case "routed-mixed-vulnerable", "routed-missing-vulnerable", "routed-three-binding-vulnerable":
		behavior = "vulnerable"
	case "routed-missing-public":
		behavior = "public"
	}
	fixture := &grpcTaskFixture{tasks: make(map[a2a.TaskID]*a2a.Task), updates: make(map[a2a.TaskID]*grpcFixtureUpdate),
		pushConfigs: make(map[a2a.TaskID]map[string]*a2a.PushConfig), mode: behavior,
		scoped: strings.HasPrefix(mode, "scoped-"), routed: strings.HasPrefix(mode, "routed-")}
	var serverOptions []grpc.ServerOption
	if strings.HasPrefix(mode, "tls-") {
		certServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		certificate := certServer.TLS.Certificates[0]
		certServer.Close()
		serverOptions = append(serverOptions, grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate},
		})))
	}
	grpcServer := grpc.NewServer(serverOptions...)
	a2agrpc.NewHandler(fixture).RegisterWith(grpcServer)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() { grpcServer.Stop(); _ = listener.Close() })
	cardReads := &atomic.Int32{}
	cardServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cardReads.Add(1)
		if r.URL.Path != "/.well-known/agent-card.json" {
			http.NotFound(w, r)
			return
		}
		address := "http://" + listener.Addr().String()
		if strings.HasPrefix(mode, "tls-") {
			address = "https://" + listener.Addr().String()
		}
		if mode == "card-mismatch" || mode == "push-card-mismatch" {
			address = "http://127.0.0.1:1"
		}
		if mode == "card-scheme-mismatch" {
			address = "https://" + listener.Addr().String()
		}
		if mode == "card-path" {
			address = "http://" + listener.Addr().String() + "/a2a"
		}
		iface := map[string]string{"protocolBinding": "GRPC", "protocolVersion": "1.0", "url": address}
		if fixture.scoped {
			iface["tenant"] = fixture.routeTenant()
		}
		if fixture.routed {
			iface["tenant"] = "A"
		}
		interfaces := []any{iface}
		if fixture.routed && !strings.HasPrefix(mode, "routed-missing") {
			other := "B"
			if mode == "routed-unmatched" {
				other = "C"
			}
			interfaces = append(interfaces, map[string]string{
				"protocolBinding": "GRPC", "protocolVersion": "1.0", "url": address, "tenant": other,
			})
		}
		if mode == "routed-mixed" || mode == "routed-mixed-vulnerable" {
			interfaces = append(interfaces, map[string]string{
				"protocolBinding": "GRPC", "protocolVersion": "1.0", "url": address,
			})
		}
		if mode == "mixed-tenants" {
			interfaces = append(interfaces, map[string]string{
				"protocolBinding": "GRPC", "protocolVersion": "1.0", "url": address, "tenant": "A",
			})
		}
		if mode == "scoped-ambiguous" {
			interfaces = append(interfaces, map[string]string{
				"protocolBinding": "GRPC", "protocolVersion": "1.0", "url": address, "tenant": "route-b",
			})
		}
		if mode == "scoped-empty" {
			iface["tenant"] = ""
		}
		if mode == "routed-empty" {
			interfaces = append(interfaces, map[string]string{
				"protocolBinding": "GRPC", "protocolVersion": "1.0", "url": address, "tenant": "",
			})
		}
		if mode == "routed-three-binding-vulnerable" {
			interfaces = append(interfaces,
				map[string]string{"protocolBinding": "JSONRPC", "protocolVersion": "1.0", "url": "http://" + r.Host + "/unused-rpc"},
				map[string]string{"protocolBinding": "HTTP+JSON", "protocolVersion": "1.0", "url": "http://" + r.Host + "/unused-rest"})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"supportedInterfaces": interfaces,
			"capabilities": map[string]bool{"streaming": strings.HasPrefix(behavior, "subscribe-"),
				"pushNotifications": strings.HasPrefix(behavior, "push-") && behavior != "push-no-capability"},
		})
	}))
	t.Cleanup(cardServer.Close)
	scheme := "grpc://"
	if strings.HasPrefix(mode, "tls-") {
		scheme = "grpcs://"
	}
	return cardServer.URL, scheme + listener.Addr().String(), fixture, cardReads
}

func TestGRPCTaskAccessOfficialSDK(t *testing.T) {
	baselineKeys := map[string]bool{}
	for _, tc := range []struct {
		mode         string
		findings     int
		inconclusive bool
	}{
		{"protected", 0, true},
		{"vulnerable", 2, false},
		{"reader-to-owner", 1, true},
		{"owner-to-reader", 1, true},
		{"tls-protected", 0, true},
		{"tls-vulnerable", 2, false},
		{"tls-untrusted", 0, true},
		{"header-auth", 0, true},
		{"public", 0, true},
		{"reader-public", 0, true},
		{"reader-public-forward-leak", 1, true},
		{"wrong-task", 1, true},
		{"redacted-owner", 0, true},
		{"reader-invalid", 0, true},
		{"unsupported", 0, true},
		{"card-mismatch", 0, true},
		{"card-scheme-mismatch", 0, true},
		{"card-path", 0, true},
		{"mixed-tenants", 0, true},
		{"scoped-ambiguous", 0, true},
		{"scoped-empty", 0, true},
		{"scoped-protected", 0, true},
		{"scoped-vulnerable", 0, true},
		{"scoped-list-leak", 0, true},
		{"scoped-subscribe-leak", 0, true},
		{"routed-missing", 0, true},
		{"routed-missing-vulnerable", 1, true},
		{"routed-missing-public", 0, true},
		{"routed-unmatched", 0, true},
		{"routed-mixed", 0, true},
		{"routed-mixed-vulnerable", 2, true},
		{"routed-three-binding-vulnerable", 2, false},
		{"routed-empty", 0, true},
		{"routed-protected", 0, true},
		{"routed-vulnerable", 2, false},
		{"routed-reader-to-owner", 1, true},
		{"routed-owner-to-reader", 1, true},
		{"routed-list-protected", 0, false},
		{"routed-list-leak", 1, false},
		{"routed-subscribe-protected", 0, true},
		{"routed-subscribe-leak", 2, true},
		{"list-protected", 0, false},
		{"list-leak", 1, false},
		{"list-anon-id-only", 1, false},
		{"list-page-two", 1, false},
		{"list-no-marker", 0, true},
		{"list-wrong-id", 0, false},
		{"list-public", 0, true},
		{"list-page-cap", 0, true},
		{"list-timeout", 0, true},
		{"subscribe-protected", 0, true},
		{"subscribe-leak", 2, true},
		{"subscribe-wrong-id", 0, true},
		{"subscribe-no-marker", 0, true},
		{"subscribe-terminal", 0, true},
		{"subscribe-terminal-event", 0, true},
		{"subscribe-public", 0, true},
		{"subscribe-timeout", 0, true},
		{"subscribe-later-leak", 2, true},
		{"subscribe-later-no-owner-update", 0, true},
		{"subscribe-later-no-cross-update", 0, true},
		{"subscribe-later-wrong-task", 0, true},
		{"subscribe-later-wrong-context", 0, true},
		{"subscribe-later-flood", 0, true},
		{"subscribe-later-update-denied", 0, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			behavior := strings.TrimPrefix(strings.TrimPrefix(tc.mode, "scoped-"), "routed-")
			target, grpcTarget, fixture, _ := newGRPCTaskFixture(t, tc.mode)
			principals := []attack.Principal{
				{Name: "owner", Tenant: "A", Token: "token-a"},
				{Name: "reader", Tenant: "B", Token: "token-b"},
			}
			if tc.mode == "header-auth" {
				principals[0].Token, principals[1].Token = "", ""
				principals[0].Headers = map[string]string{"X-Tenant-Id": "A"}
				principals[1].Headers = map[string]string{"X-Tenant-Id": "B"}
			}
			findings, err := attacka2a.NewGRPCTaskAccessExecutor(attack.RuleContext{
				ID: "a2a-grpc-task-access-001", Name: "A2A gRPC Cross-Tenant Task Disclosure", Remediation: "Check task ownership on every GetTask call.",
			}).Execute(t.Context(), target, attack.Options{
				A2AGRPCTarget: grpcTarget, TimeoutSeconds: 3,
				Principals: principals,
				SkipTLS:    tc.mode == "tls-protected" || tc.mode == "tls-vulnerable",
			})
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.inconclusive ||
				err != nil && !tc.inconclusive {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			assertUniqueFindingIdentities(t, findings)
			if tc.mode == "vulnerable" {
				for _, finding := range findings {
					baselineKeys[finding.FingerprintKey] = true
				}
			}
			if (behavior == "reader-to-owner" || behavior == "owner-to-reader") && !baselineKeys[findings[0].FingerprintKey] {
				t.Fatalf("remaining direction changed identity: %+v", findings[0])
			}
			if tc.mode == "protected" && (err == nil || !strings.Contains(err.Error(), "ListTasks is unavailable")) {
				t.Fatalf("unsupported ListTasks was reported clean: %v", err)
			}
			fixture.mu.Lock()
			var taskIDs []string
			for id := range fixture.tasks {
				taskIDs = append(taskIDs, string(id))
			}
			listCalls, subscribeCalls := fixture.listCalls, fixture.subscribeCalls
			fixture.mu.Unlock()
			maxSubscriptions := 6
			if strings.HasPrefix(behavior, "subscribe-later-") || behavior == "subscribe-no-marker" {
				maxSubscriptions = 10
			}
			if listCalls > 10 || subscribeCalls > maxSubscriptions ||
				!strings.HasPrefix(behavior, "subscribe-") && subscribeCalls != 0 {
				t.Fatalf("unbounded or unadvertised calls: list=%d subscribe=%d", listCalls, subscribeCalls)
			}
			for _, finding := range findings {
				assertOpaqueTaskFinding(t, finding, append(taskIDs, "batesian grpc ")...)
				wantConfidence := attack.ConfirmedExploit
				wantAnonymous := "anonymous: denied"
				if strings.HasPrefix(behavior, "list-") {
					wantConfidence = attack.RiskIndicator
					wantAnonymous = "anonymous list: private marker absent or denied"
				}
				if strings.HasPrefix(behavior, "subscribe-") {
					wantConfidence = attack.RiskIndicator
					wantAnonymous = "anonymous subscription: denied"
				}
				if behavior == "subscribe-leak" && (finding.Severity != "high" ||
					!strings.Contains(finding.Description, "Confirm whether the subscription grant is intended")) {
					t.Fatalf("initial subscription finding overstated its evidence: %+v", finding)
				}
				if tc.mode == "routed-missing-vulnerable" {
					wantConfidence = attack.RiskIndicator
					if finding.Severity != "medium" || !strings.Contains(finding.Evidence, "reader own-route control: unavailable") {
						t.Fatalf("single-route finding overstated its controls: %+v", finding)
					}
				}
				if finding.Confidence != wantConfidence || !strings.Contains(finding.Evidence, wantAnonymous) {
					t.Fatalf("finding lacked controls: %+v", finding)
				}
			}
			if behavior == "owner-to-reader" && !strings.Contains(findings[0].Evidence, "owner: reader (tenant B)") {
				t.Fatalf("reverse-direction finding missing: %+v", findings[0])
			}
			if behavior == "reader-to-owner" && !strings.Contains(findings[0].Evidence, "owner: owner (tenant A)") {
				t.Fatalf("forward-direction finding missing: %+v", findings[0])
			}
			if tc.mode == "reader-public-forward-leak" && !strings.Contains(findings[0].Evidence, "owner: owner (tenant A)") {
				t.Fatalf("public reverse task suppressed forward finding: %+v", findings[0])
			}
			if tc.mode == "card-mismatch" || tc.mode == "card-scheme-mismatch" ||
				tc.mode == "card-path" || strings.HasPrefix(tc.mode, "scoped-") {
				fixture.mu.Lock()
				calls := fixture.calls
				fixture.mu.Unlock()
				if calls != 0 {
					t.Fatalf("gRPC calls sent despite rejected card: %d", calls)
				}
			}
		})
	}
}

func TestGRPCListExpectedDenial(t *testing.T) {
	target, grpcTarget, _, _ := newGRPCTaskFixture(t, "list-leak")
	findings, err := attacka2a.NewGRPCTaskAccessExecutor(attack.RuleContext{
		ID: "a2a-grpc-task-access-001", Name: "A2A gRPC Cross-Tenant Task Disclosure",
	}).Execute(t.Context(), target, attack.Options{
		A2AGRPCTarget: grpcTarget, TimeoutSeconds: 3,
		Principals: []attack.Principal{
			{Name: "owner", Tenant: "A", Token: "token-a"},
			{Name: "reader", Tenant: "B", Token: "token-b"},
		},
		ExpectedDenials: []attack.ExpectedDenial{{
			Operation: attack.A2ATasksList, Caller: "reader", CallerTenant: "B", Owner: "owner", OwnerTenant: "A",
		}},
	})
	if err != nil || len(findings) != 1 || findings[0].Confidence != attack.ConfirmedExploit ||
		findings[0].Severity != "medium" || !strings.Contains(findings[0].Evidence, "expected denial") {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestGRPCTaskAccessDryRunSendsNothing(t *testing.T) {
	target, grpcTarget, fixture, cardReads := newGRPCTaskFixture(t, "vulnerable")
	recorder := &attack.Recorder{}
	_, err := attacka2a.NewGRPCTaskAccessExecutor(attack.RuleContext{}).Execute(t.Context(), target, attack.Options{
		A2AGRPCTarget: grpcTarget, DryRun: true, Recorder: recorder,
		Principals: []attack.Principal{
			{Name: "owner", Tenant: "A", Token: "token-a"},
			{Name: "reader", Tenant: "B", Token: "token-b"},
		},
	})
	if err != nil || cardReads.Load() != 0 || len(recorder.Requests()) != 27 {
		t.Fatalf("dry run err=%v card reads=%d plan=%+v", err, cardReads.Load(), recorder.Requests())
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.calls != 0 {
		t.Fatalf("dry run sent %d gRPC calls", fixture.calls)
	}
}
