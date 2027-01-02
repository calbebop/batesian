package a2a_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/calbebop/batesian/internal/attack"
	attacka2a "github.com/calbebop/batesian/internal/attack/a2a"
)

func (f *grpcTaskFixture) pushTask(reqTenant string, taskID a2a.TaskID) (string, error) {
	if !f.validListTenant(reqTenant) || f.tasks[taskID] == nil {
		return "", a2a.ErrTaskNotFound
	}
	owner := "A"
	if strings.Contains(f.tasks[taskID].History[0].Parts[0].Text(), "reader") {
		owner = "B"
	}
	return owner, nil
}

func (f *grpcTaskFixture) pushAllowed(who, owner, operation string) bool {
	return who == owner || who != "" && (f.mode == "push-all" || f.mode == "push-"+operation ||
		f.mode == "push-"+operation+"-wrong" || f.mode == "push-"+operation+"-ack")
}

func (f *grpcTaskFixture) CreateTaskPushConfig(ctx context.Context, req *a2a.PushConfig) (*a2a.PushConfig, error) {
	if req == nil {
		return nil, a2a.ErrInvalidParams
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.mode == "push-unsupported" {
		return nil, a2a.ErrPushNotificationNotSupported
	}
	owner, err := f.pushTask(req.Tenant, req.TaskID)
	if err != nil {
		return nil, err
	}
	if !f.pushAllowed(grpcFixturePrincipal(ctx), owner, "write") {
		return nil, a2a.ErrTaskNotFound
	}
	if f.pushConfigs[req.TaskID] == nil {
		f.pushConfigs[req.TaskID] = make(map[string]*a2a.PushConfig)
	}
	copy := *req
	if strings.HasPrefix(f.mode, "push-callback-") {
		f.pushCallbackPrivate = append(f.pushCallbackPrivate, string(req.TaskID), req.URL, req.Token)
		if req.Auth != nil {
			f.pushCallbackPrivate = append(f.pushCallbackPrivate, req.Auth.Credentials)
		}
	}
	if f.mode == "push-callback-dropped-auth" {
		copy.Auth = nil
	}
	if f.mode == "push-write-ack" && grpcFixturePrincipal(ctx) != owner {
		return &copy, nil
	}
	f.pushConfigs[req.TaskID][req.ID] = &copy
	return f.pushCallbackReply(&copy), nil
}

func (f *grpcTaskFixture) pushCallbackReply(config *a2a.PushConfig) *a2a.PushConfig {
	copy := *config
	if strings.HasPrefix(f.mode, "push-callback-masked-") {
		copy.Token = "masked-token-canary"
	}
	if copy.Auth != nil {
		auth := *copy.Auth
		copy.Auth = &auth
		switch {
		case strings.HasPrefix(f.mode, "push-callback-withheld-"):
			copy.Token = ""
			copy.Auth.Credentials = ""
		case strings.HasPrefix(f.mode, "push-callback-masked-"):
			copy.Auth.Credentials = "masked-credential-canary"
		case strings.HasPrefix(f.mode, "push-callback-no-auth-"):
			copy.Auth = nil
		}
	}
	return &copy
}

func (f *grpcTaskFixture) GetTaskPushConfig(ctx context.Context, req *a2a.GetTaskPushConfigRequest) (*a2a.PushConfig, error) {
	if req == nil {
		return nil, a2a.ErrInvalidParams
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	owner, err := f.pushTask(req.Tenant, req.TaskID)
	if err != nil || !f.pushAllowed(grpcFixturePrincipal(ctx), owner, "read") {
		return nil, a2a.ErrTaskNotFound
	}
	config := f.pushConfigs[req.TaskID][req.ID]
	if config == nil {
		return nil, a2a.ErrTaskNotFound
	}
	copy := *config
	if f.mode == "push-read-wrong" && grpcFixturePrincipal(ctx) != owner {
		copy.URL = "https://unrelated.example/cb"
	}
	return f.pushCallbackReply(&copy), nil
}

func (f *grpcTaskFixture) ListTaskPushConfigs(ctx context.Context, req *a2a.ListTaskPushConfigRequest) (*a2a.ListTaskPushConfigResponse, error) {
	if req == nil {
		return nil, a2a.ErrInvalidParams
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	owner, err := f.pushTask(req.Tenant, req.TaskID)
	if err != nil || !f.pushAllowed(grpcFixturePrincipal(ctx), owner, "list") {
		return nil, a2a.ErrTaskNotFound
	}
	resp := &a2a.ListTaskPushConfigResponse{}
	for _, config := range f.pushConfigs[req.TaskID] {
		copy := *config
		if f.mode == "push-list-wrong" && grpcFixturePrincipal(ctx) != owner {
			copy.URL = "https://unrelated.example/cb"
		}
		resp.Configs = append(resp.Configs, &copy)
	}
	return resp, nil
}

func (f *grpcTaskFixture) DeleteTaskPushConfig(ctx context.Context, req *a2a.DeleteTaskPushConfigRequest) error {
	if req == nil {
		return a2a.ErrInvalidParams
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	owner, err := f.pushTask(req.Tenant, req.TaskID)
	if err != nil || !f.pushAllowed(grpcFixturePrincipal(ctx), owner, "delete") {
		return a2a.ErrTaskNotFound
	}
	if f.pushConfigs[req.TaskID][req.ID] == nil {
		return a2a.ErrTaskNotFound
	}
	if f.mode == "push-delete-ack" && grpcFixturePrincipal(ctx) != owner {
		return nil
	}
	delete(f.pushConfigs[req.TaskID], req.ID)
	return nil
}

func TestGRPCPushConfigOfficialSDK(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		findings   int
		incomplete bool
	}{
		{"push-protected", 0, false},
		{"push-read", 2, false},
		{"push-list", 2, false},
		{"push-write", 2, false},
		{"push-delete", 2, false},
		{"push-all", 8, false},
		{"push-read-wrong", 0, true},
		{"push-list-wrong", 0, false},
		{"push-write-ack", 0, true},
		{"push-delete-ack", 0, false},
		{"push-public", 0, true},
		{"push-unsupported", 0, true},
		{"push-no-capability", 0, false},
		{"routed-push-all", 8, false},
		{"scoped-push-all", 0, true},
		{"push-card-mismatch", 0, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			target, grpcTarget, fixture, _ := newGRPCTaskFixture(t, tc.mode)
			state := &attack.TargetState{}
			findings, err := attacka2a.NewGRPCPushConfigExecutor(attack.RuleContext{
				ID: "a2a-grpc-push-config-001", Name: "A2A gRPC Push Config Isolation",
			}).Execute(t.Context(), target, attack.Options{
				A2AGRPCTarget: grpcTarget, TimeoutSeconds: 3, TargetState: state,
				Principals: []attack.Principal{
					{Name: "owner", Tenant: "A", Token: "token-a"},
					{Name: "reader", Tenant: "B", Token: "token-b"},
				},
			})
			if len(findings) != tc.findings || errors.Is(err, attack.ErrInconclusive) != tc.incomplete ||
				err != nil && !tc.incomplete {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			assertUniqueFindingIdentities(t, findings)
			if tc.findings > 0 {
				for _, finding := range findings {
					assertOpaqueTaskFinding(t, finding, "batesian-grpc-")
					if finding.Confidence != attack.RiskIndicator || finding.Access == nil {
						t.Fatalf("incorrect finding confidence or access: %+v", finding)
					}
				}
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if (tc.mode == "push-no-capability" || tc.mode == "push-card-mismatch" ||
				tc.mode == "scoped-push-all") && fixture.calls != 0 {
				t.Fatalf("sent %d gRPC calls without a matching advertised capability and route", fixture.calls)
			}
			for _, configs := range fixture.pushConfigs {
				if len(configs) != 0 {
					t.Fatalf("scanner-created push configs remained: %+v", configs)
				}
			}
			if tc.mode == "push-protected" || tc.mode == "push-all" {
				var cleaned int
				for _, object := range state.Snapshot() {
					if object.Kind == "a2a_push_config" && object.Cleanup == attack.CleanupCompleted {
						cleaned++
					}
				}
				if cleaned < 2 {
					t.Fatalf("cleanup not recorded: %+v", state.Snapshot())
				}
			}
			if tc.mode == "push-write-ack" {
				var unverified int
				for _, object := range state.Snapshot() {
					if object.Kind == "a2a_push_config" && object.Creation == "unverified" {
						unverified++
					}
				}
				if unverified != 2 {
					t.Fatalf("unconfirmed writes not tracked: %+v", state.Snapshot())
				}
			}
		})
	}
}

func TestGRPCPushConfigExpectedDenial(t *testing.T) {
	target, grpcTarget, _, _ := newGRPCTaskFixture(t, "push-write")
	findings, err := attacka2a.NewGRPCPushConfigExecutor(attack.RuleContext{
		ID: "a2a-grpc-push-config-001", Name: "A2A gRPC Push Config Isolation",
	}).Execute(t.Context(), target, attack.Options{
		A2AGRPCTarget: grpcTarget, TimeoutSeconds: 3,
		Principals: []attack.Principal{
			{Name: "owner", Tenant: "A", Token: "token-a"},
			{Name: "reader", Tenant: "B", Token: "token-b"},
		},
		ExpectedDenials: []attack.ExpectedDenial{{Operation: attack.A2APushConfigsWrite,
			Caller: "reader", CallerTenant: "B", Owner: "owner", OwnerTenant: "A"}},
	})
	if err != nil || len(findings) != 2 || findings[0].Confidence != attack.ConfirmedExploit ||
		findings[1].Confidence != attack.RiskIndicator {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestGRPCPushConfigDryRunSendsNothing(t *testing.T) {
	target, grpcTarget, fixture, cardReads := newGRPCTaskFixture(t, "push-all")
	recorder := &attack.Recorder{}
	_, err := attacka2a.NewGRPCPushConfigExecutor(attack.RuleContext{}).Execute(t.Context(), target, attack.Options{
		A2AGRPCTarget: grpcTarget, DryRun: true, Recorder: recorder,
		Principals: []attack.Principal{
			{Name: "owner", Tenant: "A", Token: "token-a"},
			{Name: "reader", Tenant: "B", Token: "token-b"},
		},
	})
	if err != nil || cardReads.Load() != 0 || len(recorder.Requests()) == 0 {
		t.Fatalf("dry run err=%v card reads=%d plan=%+v", err, cardReads.Load(), recorder.Requests())
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.calls != 0 {
		t.Fatalf("dry run sent %d gRPC calls", fixture.calls)
	}
}
