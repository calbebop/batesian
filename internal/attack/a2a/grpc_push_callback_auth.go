package a2a

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
	"github.com/calbebop/batesian/internal/httpx"
	"github.com/calbebop/batesian/internal/oob"
	"google.golang.org/grpc/status"
)

// GRPCPushCallbackAuthExecutor checks webhook credentials on gRPC push delivery.
type GRPCPushCallbackAuthExecutor struct{ rule attack.RuleContext }

func init() {
	attack.Register("a2a-grpc-push-callback-auth", func(rc attack.RuleContext) attack.Executor {
		return NewGRPCPushCallbackAuthExecutor(rc)
	})
}

func NewGRPCPushCallbackAuthExecutor(rc attack.RuleContext) *GRPCPushCallbackAuthExecutor {
	return &GRPCPushCallbackAuthExecutor{rule: rc}
}

func (e *GRPCPushCallbackAuthExecutor) Execute(ctx context.Context, target string, opts attack.Options) (findings []attack.Finding, resultErr error) {
	if opts.A2AGRPCTarget == "" {
		return nil, fmt.Errorf("%w: configure a2a_grpc_target or --a2a-grpc-target", attack.ErrInconclusive)
	}
	grpcTarget, err := attack.ParseA2AGRPCTarget(opts.A2AGRPCTarget)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", attack.ErrInconclusive, err)
	}
	if opts.Proxy != "" {
		return nil, fmt.Errorf("%w: A2A gRPC does not support --proxy", attack.ErrInconclusive)
	}
	if opts.OOBListenerURL != "" {
		return nil, fmt.Errorf("%w: this gRPC rule requires a local callback listener to verify delivery", attack.ErrInconclusive)
	}

	owner := attack.Principal{Token: opts.Token}
	if len(opts.Principals) > 0 {
		owner = opts.Principals[0]
	}
	ownerHeaders := principalHeaders(owner)
	if len(ownerHeaders) == 0 {
		return nil, fmt.Errorf("%w: an authenticated principal is required for the disposable task", attack.ErrInconclusive)
	}
	if _, err := grpcCallContext(ctx, ownerHeaders); err != nil {
		return nil, fmt.Errorf("%w: invalid gRPC principal metadata: %v", attack.ErrInconclusive, err)
	}
	vars := attack.NewVars(target, "")
	if opts.DryRun {
		_, _ = principalClient(opts, vars, owner).GET(ctx,
			endpoint.AppendPath(vars.BaseURL, cardPathPrimary), a2aVersionHeaders(owner.Headers, "1.0"))
		if opts.Recorder != nil {
			for _, method := range []string{
				"SendMessage", "CreateTaskPushNotificationConfig", "GetTaskPushNotificationConfig",
				"CreateTaskPushNotificationConfig", "GetTaskPushNotificationConfig", "SendMessage",
				"GetTaskPushNotificationConfig", "DeleteTaskPushNotificationConfig",
				"GetTaskPushNotificationConfig", "GetTaskPushNotificationConfig",
				"DeleteTaskPushNotificationConfig", "GetTaskPushNotificationConfig",
			} {
				opts.Recorder.RecordGRPC(opts.A2AGRPCTarget, method)
			}
		}
		return nil, nil
	}

	card, ok := grpcDiscoveryCard(ctx, principalClient(opts, vars, owner), vars.BaseURL, owner.Headers)
	if !ok {
		return nil, fmt.Errorf("%w: A2A v1.0 Agent Card unavailable", attack.ErrInconclusive)
	}
	if !card.Capabilities.PushNotifications {
		return nil, nil
	}
	tenant, ok := grpcPushCallbackTenant(card, grpcTarget, owner.Tenant)
	if !ok {
		return nil, fmt.Errorf("%w: no matching A2A v1.0 gRPC route for the configured principal", attack.ErrInconclusive)
	}
	if opts.TimeoutSeconds <= 0 {
		opts.TimeoutSeconds = 10
	}
	timeout, err := httpx.TimeoutDuration(opts.TimeoutSeconds)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gRPC request timeout: %v", attack.ErrInconclusive, err)
	}

	listener := oob.New()
	listenerURL, err := listener.Start()
	if err != nil {
		return nil, fmt.Errorf("%w: starting callback listener: %v", attack.ErrInconclusive, err)
	}
	listener.ExpectMarker("/batesian-grpc-callback-" + vars.RandID + "/")
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = listener.Stop(stopCtx)
	}()
	conn, err := dialA2AGRPC(grpcTarget, opts.SkipTLS)
	if err != nil {
		return nil, fmt.Errorf("%w: could not initialize A2A gRPC client: %v", attack.ErrInconclusive, err)
	}
	defer conn.Close()
	client := a2apb.NewA2AServiceClient(conn)
	marker := "batesian-grpc-callback-" + vars.RandID
	controlURL := listenerURL + "/" + marker + "/control"
	probeURL := listenerURL + "/" + marker + "/probe"
	taskID, contextID, err := grpcPushCallbackTask(ctx, client, timeout, ownerHeaders, tenant, marker, vars.RandID)
	if err != nil {
		return nil, err
	}
	if grpcReadTask(ctx, client, timeout, ownerHeaders, tenant, taskID, marker).location == "" {
		opts.TargetState.Record(attack.TargetObject{Kind: "a2a_task", Creation: "unverified", ID: taskID,
			Endpoint: opts.A2AGRPCTarget, Cleanup: attack.CleanupUnavailable,
			CleanupDetail: "owner readback did not confirm the disposable task"})
		return nil, fmt.Errorf("%w: owner readback did not confirm the marked gRPC task", attack.ErrInconclusive)
	}
	opts.TargetState.Record(attack.TargetObject{Kind: "a2a_task", Creation: "accepted", ID: taskID,
		Endpoint: opts.A2AGRPCTarget, Cleanup: attack.CleanupUnavailable,
		CleanupDetail: "A2A tasks have no delete operation"})

	credentialBytes := make([]byte, 32)
	if _, err := rand.Read(credentialBytes); err != nil {
		return nil, fmt.Errorf("%w: generating webhook credential: %v", attack.ErrInconclusive, err)
	}
	credential := hex.EncodeToString(credentialBytes)
	configs := []struct{ id, callback string }{}
	defer func() {
		for i := len(configs) - 1; i >= 0; i-- {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
			line := grpcPushCleanup(cleanupCtx, client, timeout, opts.TargetState, opts.A2AGRPCTarget,
				ownerHeaders, tenant, taskID, configs[i].id, configs[i].callback)
			cancel()
			for j := range findings {
				findings[j].Evidence += "\n" + line
			}
		}
	}()
	var authReadback string
	for _, config := range []struct {
		id, callback, token string
		auth                *a2apb.AuthenticationInfo
	}{
		{"control-" + vars.RandID, controlURL, "control-token-" + vars.RandID, nil},
		{"probe-" + vars.RandID, probeURL, "probe-token-" + vars.RandID,
			&a2apb.AuthenticationInfo{Scheme: "Bearer", Credentials: credential}},
	} {
		id, readback, createErr := grpcPushCallbackConfig(ctx, client, timeout, ownerHeaders, tenant, taskID,
			config.id, config.callback, config.token, config.auth, opts.TargetState, opts.A2AGRPCTarget)
		if id != "" {
			configs = append(configs, struct{ id, callback string }{id, config.callback})
		}
		if createErr != nil {
			return nil, createErr
		}
		if config.auth != nil {
			authReadback = readback
		}
	}
	if err := grpcPushCallbackUpdate(ctx, client, timeout, ownerHeaders, tenant, taskID, contextID, vars.RandID); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(10 * time.Second)
	var control, probe *oob.Callback
	for time.Until(deadline) > 0 && (control == nil || probe == nil) {
		cb, received := listener.WaitForMarker(ctx, time.Until(deadline), "/"+marker+"/")
		if !received {
			break
		}
		if !isTaskNotification(cb, taskID) {
			continue
		}
		switch cb.URL {
		case "/" + marker + "/control":
			control = cb
		case "/" + marker + "/probe":
			probe = cb
		}
	}
	if control == nil {
		return nil, fmt.Errorf("%w: no task-matched delivery control reached the local listener", attack.ErrInconclusive)
	}
	if probe == nil {
		return nil, fmt.Errorf("%w: authenticated push notification did not reach the local listener", attack.ErrInconclusive)
	}
	authz := callbackHeader(probe, "Authorization")
	if bearerCredentialPresent(authz, credential) {
		return nil, nil
	}
	return []attack.Finding{{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "high", Confidence: attack.ConfirmedExploit,
		Title: "A2A gRPC push notification lacked the configured webhook credential",
		Description: "The agent accepted a gRPC push configuration with Bearer authentication, " +
			"then sent a task-matched notification without that credential. A separate delivery control succeeded.",
		Evidence: fmt.Sprintf("binding: gRPC/v1.0\nBearer credential readback: %s\ndelivery control: received\nauthenticated callback: received\n"+
			"Authorization header present: %s\nconfigured Bearer credential matched: no\ncallback URL, task ID, and credentials omitted",
			authReadback, yesNo(authz != "")),
		Remediation: e.rule.Remediation, TargetURL: opts.A2AGRPCTarget,
	}}, nil
}

func grpcPushCallbackTenant(card a2aDiscoveryCard, target attack.A2AGRPCTarget, configured string) (string, bool) {
	unscoped := false
	for _, iface := range card.SupportedInterfaces {
		if !strings.EqualFold(iface.ProtocolBinding, "GRPC") || iface.ProtocolVersion != "1.0" {
			continue
		}
		address, scheme := grpcCardAddress(iface.URL)
		if address != target.Address || ((scheme == "https" || scheme == "grpcs") != target.Secure) {
			continue
		}
		if iface.Tenant == nil {
			unscoped = true
		} else if configured != "" && *iface.Tenant == configured {
			return configured, true
		}
	}
	return "", unscoped
}

func grpcPushCallbackTask(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, tenant, marker, randID string) (string, string, error) {
	resp, err := grpcPushCall(ctx, timeout, headers, func(callCtx context.Context) (*a2apb.SendMessageResponse, error) {
		return client.SendMessage(callCtx, &a2apb.SendMessageRequest{
			Tenant: tenant,
			Message: &a2apb.Message{MessageId: randID + "-create", Role: a2apb.Role_ROLE_USER,
				Parts: []*a2apb.Part{{Content: &a2apb.Part_Text{Text: marker}}}},
			Configuration: &a2apb.SendMessageConfiguration{ReturnImmediately: true},
		})
	})
	if err != nil || resp.GetTask().GetId() == "" || resp.GetTask().GetContextId() == "" {
		return "", "", fmt.Errorf("%w: gRPC SendMessage did not create a task with context (status %s)",
			attack.ErrInconclusive, grpcStatus(err))
	}
	return resp.GetTask().GetId(), resp.GetTask().GetContextId(), nil
}

func grpcPushCallbackConfig(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, tenant, taskID, requestedID, callback, token string,
	auth *a2apb.AuthenticationInfo, state *attack.TargetState, target string) (string, string, error) {
	created, err := grpcPushCall(ctx, timeout, headers, func(callCtx context.Context) (*a2apb.TaskPushNotificationConfig, error) {
		return client.CreateTaskPushNotificationConfig(callCtx, &a2apb.TaskPushNotificationConfig{
			Tenant: tenant, TaskId: taskID, Id: requestedID, Url: callback, Token: token, Authentication: auth,
		})
	})
	if err != nil || created == nil || created.GetId() == "" ||
		!grpcPushMatches(created, tenant, taskID, created.GetId(), callback) {
		if created != nil {
			state.Record(attack.TargetObject{Kind: "a2a_push_config", Creation: "unverified",
				ID: created.GetId(), ParentID: taskID, Endpoint: target, Cleanup: attack.CleanupUnavailable,
				CleanupDetail: "create response did not confirm the requested callback"})
		}
		return "", "", fmt.Errorf("%w: gRPC push configuration was not accepted (status %s)",
			attack.ErrInconclusive, grpcStatus(err))
	}
	id := created.GetId()
	readback, getErr := grpcPushGetCall(ctx, client, timeout, headers, tenant, taskID, id)
	if getErr != nil || !grpcPushMatches(readback, tenant, taskID, id, callback) {
		return id, "", fmt.Errorf("%w: gRPC push configuration readback did not match", attack.ErrInconclusive)
	}
	if auth == nil {
		return id, "", nil
	}
	returnedAuth := readback.GetAuthentication()
	switch {
	case returnedAuth == nil:
		return id, "no authentication returned", nil
	case returnedAuth.GetCredentials() == "":
		return id, "withheld", nil
	case returnedAuth.GetCredentials() == auth.Credentials:
		return id, "returned", nil
	default:
		return id, "changed", nil
	}
}

func grpcPushCallbackUpdate(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, tenant, taskID, contextID, randID string) error {
	resp, err := grpcPushCall(ctx, timeout, headers, func(callCtx context.Context) (*a2apb.SendMessageResponse, error) {
		return client.SendMessage(callCtx, &a2apb.SendMessageRequest{
			Tenant: tenant,
			Message: &a2apb.Message{MessageId: randID + "-update", Role: a2apb.Role_ROLE_USER,
				TaskId: taskID, ContextId: contextID,
				Parts: []*a2apb.Part{{Content: &a2apb.Part_Text{Text: "batesian grpc callback update " + randID}}}},
			Configuration: &a2apb.SendMessageConfiguration{ReturnImmediately: true},
		})
	})
	if err != nil || resp.GetTask().GetId() != taskID && resp.GetMessage().GetTaskId() != taskID {
		return fmt.Errorf("%w: gRPC task update did not confirm the disposable task (status %s)",
			attack.ErrInconclusive, grpcStatus(err))
	}
	return nil
}

func grpcStatus(err error) string {
	if err == nil {
		return "OK"
	}
	return status.Code(err).String()
}

var _ attack.Executor = (*GRPCPushCallbackAuthExecutor)(nil)
