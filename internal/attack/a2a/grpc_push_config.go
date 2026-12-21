package a2a

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
	"github.com/calbebop/batesian/internal/httpx"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// GRPCPushConfigExecutor checks ownership of gRPC push configurations.
type GRPCPushConfigExecutor struct{ rule attack.RuleContext }

func init() {
	attack.Register("a2a-grpc-push-config", func(rc attack.RuleContext) attack.Executor {
		return NewGRPCPushConfigExecutor(rc)
	})
}

func NewGRPCPushConfigExecutor(rc attack.RuleContext) *GRPCPushConfigExecutor {
	return &GRPCPushConfigExecutor{rule: rc}
}

func (e *GRPCPushConfigExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	if opts.A2AGRPCTarget == "" {
		return nil, fmt.Errorf("%w: configure a2a_grpc_target or --a2a-grpc-target", attack.ErrInconclusive)
	}
	grpcTarget, err := attack.ParseA2AGRPCTarget(opts.A2AGRPCTarget)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", attack.ErrInconclusive, err)
	}
	if opts.Proxy != "" {
		return nil, fmt.Errorf("%w: A2A gRPC checks do not support --proxy", attack.ErrInconclusive)
	}
	owner, reader, err := twoPrincipals(opts)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(owner.Tenant) == "" || strings.TrimSpace(reader.Tenant) == "" ||
		strings.EqualFold(strings.TrimSpace(owner.Tenant), strings.TrimSpace(reader.Tenant)) {
		return nil, fmt.Errorf("%w: distinct tenant labels are required", attack.ErrInconclusive)
	}
	ownerHeaders, readerHeaders := principalHeaders(owner), principalHeaders(reader)
	if _, err := grpcCallContext(ctx, ownerHeaders); err != nil {
		return nil, fmt.Errorf("%w: owner gRPC metadata: %v", attack.ErrInconclusive, err)
	}
	if _, err := grpcCallContext(ctx, readerHeaders); err != nil {
		return nil, fmt.Errorf("%w: reader gRPC metadata: %v", attack.ErrInconclusive, err)
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	if opts.DryRun {
		_, _ = principalClient(opts, vars, owner).GET(ctx,
			endpoint.AppendPath(vars.BaseURL, cardPathPrimary), a2aVersionHeaders(owner.Headers, "1.0"))
		if opts.Recorder != nil {
			for _, method := range []string{
				"SendMessage", "SendMessage", "GetTask", "GetTask", "GetTask", "GetTask",
				"GetTask", "GetTask", "CreateTaskPushNotificationConfig", "CreateTaskPushNotificationConfig",
				"GetTaskPushNotificationConfig", "GetTaskPushNotificationConfig", "GetTaskPushNotificationConfig",
				"ListTaskPushNotificationConfigs", "ListTaskPushNotificationConfigs",
				"DeleteTaskPushNotificationConfig", "DeleteTaskPushNotificationConfig",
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
	routes, routeIncomplete := grpcCardRoutes(card, grpcTarget, owner.Tenant, reader.Tenant)
	if len(routes) == 0 {
		return nil, fmt.Errorf("%w: no matching A2A v1.0 gRPC route for both principals", attack.ErrInconclusive)
	}
	if opts.TimeoutSeconds <= 0 {
		opts.TimeoutSeconds = 10
	}
	timeout, err := httpx.TimeoutDuration(opts.TimeoutSeconds)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gRPC request timeout: %v", attack.ErrInconclusive, err)
	}
	conn, err := dialA2AGRPC(grpcTarget, opts.SkipTLS)
	if err != nil {
		return nil, fmt.Errorf("%w: could not initialize A2A gRPC client: %v", attack.ErrInconclusive, err)
	}
	defer conn.Close()
	client := a2apb.NewA2AServiceClient(conn)
	var findings []attack.Finding
	var incomplete error
	if routeIncomplete {
		incomplete = fmt.Errorf("%w: some advertised gRPC tenant routes could not be paired", attack.ErrInconclusive)
	}
	for _, route := range routes {
		if route.single {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: a single scoped gRPC route lacks a reader own-route control", attack.ErrInconclusive))
			continue
		}
		got, probeErr := e.probeRoute(ctx, client, timeout, opts, vars.RandID, owner, reader,
			ownerHeaders, readerHeaders, route)
		for i := range got {
			if route.scoped {
				got[i].FingerprintKey += ":scoped"
			}
		}
		findings = append(findings, got...)
		incomplete = errors.Join(incomplete, probeErr)
	}
	return findings, incomplete
}

func (e *GRPCPushConfigExecutor) probeRoute(ctx context.Context, client a2apb.A2AServiceClient,
	timeout time.Duration, opts attack.Options, randID string, owner, reader attack.Principal,
	ownerHeaders, readerHeaders map[string]string, route grpcCardRoute) ([]attack.Finding, error) {
	principals := []attack.Principal{owner, reader}
	headers := []map[string]string{ownerHeaders, readerHeaders}
	tenants := []string{route.owner, route.reader}
	tasks := make([]string, 2)
	markers := []string{"batesian grpc push owner " + randID, "batesian grpc push reader " + randID}
	for i := range principals {
		messageID := randID + "-push-owner"
		if i == 1 {
			messageID = randID + "-push-reader"
		}
		id, err := grpcCreateTask(ctx, client, timeout, headers[i], tenants[i], markers[i], messageID)
		if err != nil {
			return nil, err
		}
		tasks[i] = id
		opts.TargetState.Record(attack.TargetObject{Kind: "a2a_task", Creation: "accepted", ID: id,
			Endpoint: opts.A2AGRPCTarget, Cleanup: attack.CleanupUnavailable,
			CleanupDetail: "A2A tasks have no delete operation"})
	}
	if tasks[0] == tasks[1] {
		return nil, fmt.Errorf("%w: both principals received the same gRPC task ID", attack.ErrInconclusive)
	}
	for i := range principals {
		if grpcReadTask(ctx, client, timeout, headers[i], tenants[i], tasks[i], markers[i]).location == "" {
			return nil, fmt.Errorf("%w: a principal could not read its own marked gRPC task", attack.ErrInconclusive)
		}
	}
	var findings []attack.Finding
	var incomplete error
	for i := range principals {
		got, err := e.probeDirection(ctx, client, timeout, opts, principals[i], principals[1-i],
			headers[i], headers[1-i], tenants[i], tasks[i], markers[i], randID)
		findings = append(findings, got...)
		incomplete = errors.Join(incomplete, err)
	}
	return findings, incomplete
}

func (e *GRPCPushConfigExecutor) probeDirection(ctx context.Context, client a2apb.A2AServiceClient,
	timeout time.Duration, opts attack.Options, owner, reader attack.Principal,
	ownerHeaders, readerHeaders map[string]string, ownerTenant, taskID, marker, randID string) (findings []attack.Finding, err error) {
	anonymous := grpcReadTask(ctx, client, timeout, nil, ownerTenant, taskID, marker)
	crossTask := grpcReadTask(ctx, client, timeout, readerHeaders, ownerTenant, taskID, marker)
	if !anonymous.denied || anonymous.unknown || !crossTask.denied || crossTask.unknown {
		return nil, fmt.Errorf("%w: owner task was not proven private to the configured principal", attack.ErrInconclusive)
	}
	callback := "https://batesian-grpc-owner-" + randID + ".example/cb"
	ownerID := "owner-" + randID
	created, createErr := grpcPushCall(ctx, timeout, ownerHeaders, func(callCtx context.Context) (*a2apb.TaskPushNotificationConfig, error) {
		return client.CreateTaskPushNotificationConfig(callCtx, &a2apb.TaskPushNotificationConfig{
			Tenant: ownerTenant, TaskId: taskID, Id: ownerID, Url: callback, Token: "owner-" + randID})
	})
	if createErr != nil || created == nil || created.GetId() == "" || created.GetTaskId() != taskID || created.GetUrl() != callback {
		if createErr == nil && created != nil {
			opts.TargetState.Record(attack.TargetObject{Kind: "a2a_push_config", Creation: "unverified",
				ID: created.GetId(), ParentID: taskID, Endpoint: opts.A2AGRPCTarget,
				Cleanup: attack.CleanupUnavailable, CleanupDetail: "owner create response did not confirm the requested callback"})
		}
		return nil, fmt.Errorf("%w: owner gRPC push configuration could not be created (status %s)",
			attack.ErrInconclusive, status.Code(createErr))
	}
	ownerID = created.GetId()
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
		defer cancel()
		line := grpcPushCleanup(cleanupCtx, client, timeout, opts.TargetState, opts.A2AGRPCTarget,
			ownerHeaders, ownerTenant, taskID, ownerID, callback)
		for i := range findings {
			findings[i].Evidence += "\n" + line
		}
	}()
	ownerGet := grpcPushGet(ctx, client, timeout, ownerHeaders, ownerTenant, taskID, ownerID)
	if !grpcPushMatches(ownerGet, ownerTenant, taskID, ownerID, callback) {
		return nil, fmt.Errorf("%w: owner gRPC push-config readback did not match", attack.ErrInconclusive)
	}
	crossGet, readErr := grpcPushGetCall(ctx, client, timeout, readerHeaders, ownerTenant, taskID, ownerID)
	if grpcPushMatches(crossGet, ownerTenant, taskID, ownerID, callback) {
		findings = append(findings, e.finding(opts, owner, reader, "read"))
	} else if !grpcPushDenied(readErr) {
		err = errors.Join(err, fmt.Errorf("%w: cross-principal gRPC push-config read was not judged (status %s)",
			attack.ErrInconclusive, status.Code(readErr)))
	}
	ownerListed, ownerListErr := grpcPushList(ctx, client, timeout, ownerHeaders, ownerTenant, ownerTenant, taskID, ownerID, callback)
	if ownerListed && ownerListErr == nil {
		crossListed, listErr := grpcPushList(ctx, client, timeout, readerHeaders, ownerTenant, ownerTenant, taskID, ownerID, callback)
		if crossListed {
			findings = append(findings, e.finding(opts, owner, reader, "list"))
		} else if listErr != nil && !grpcPushDenied(listErr) {
			err = errors.Join(err, fmt.Errorf("%w: cross-principal gRPC push-config list was not judged (status %s)",
				attack.ErrInconclusive, status.Code(listErr)))
		}
	} else {
		err = errors.Join(err, fmt.Errorf("%w: owner gRPC push-config list control unavailable", attack.ErrInconclusive))
	}
	otherCallback := "https://batesian-grpc-cross-" + randID + ".example/cb"
	otherID := "cross-" + randID
	otherCreated, writeErr := grpcPushCall(ctx, timeout, readerHeaders, func(callCtx context.Context) (*a2apb.TaskPushNotificationConfig, error) {
		return client.CreateTaskPushNotificationConfig(callCtx, &a2apb.TaskPushNotificationConfig{
			Tenant: ownerTenant, TaskId: taskID, Id: otherID, Url: otherCallback, Token: "cross-" + randID})
	})
	if otherCreated != nil && otherCreated.GetId() != "" {
		otherID = otherCreated.GetId()
	}
	otherGet, _ := grpcPushGetCall(ctx, client, timeout, ownerHeaders, ownerTenant, taskID, otherID)
	if grpcPushMatches(otherGet, ownerTenant, taskID, otherID, otherCallback) {
		findings = append(findings, e.finding(opts, owner, reader, "write"))
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
			defer cancel()
			line := grpcPushCleanup(cleanupCtx, client, timeout, opts.TargetState, opts.A2AGRPCTarget,
				ownerHeaders, ownerTenant, taskID, otherID, otherCallback)
			for i := range findings {
				findings[i].Evidence += "\n" + line
			}
		}()
	} else if !grpcPushDenied(writeErr) || otherCreated != nil {
		opts.TargetState.Record(attack.TargetObject{Kind: "a2a_push_config", Creation: "unverified",
			ID: otherID, ParentID: taskID, Endpoint: opts.A2AGRPCTarget,
			Cleanup: attack.CleanupUnavailable, CleanupDetail: "cross-principal create was not confirmed by owner readback"})
		err = errors.Join(err, fmt.Errorf("%w: cross-principal gRPC push-config write was not judged (status %s)",
			attack.ErrInconclusive, status.Code(writeErr)))
	}
	if !grpcPushMatches(grpcPushGet(ctx, client, timeout, ownerHeaders, ownerTenant, taskID, ownerID),
		ownerTenant, taskID, ownerID, callback) {
		return findings, errors.Join(err, fmt.Errorf("%w: owner push config changed after cross-principal write", attack.ErrInconclusive))
	}
	_, deleteErr := grpcPushCall(ctx, timeout, readerHeaders, func(callCtx context.Context) (*emptypb.Empty, error) {
		return client.DeleteTaskPushNotificationConfig(callCtx, &a2apb.DeleteTaskPushNotificationConfigRequest{
			Tenant: ownerTenant, TaskId: taskID, Id: ownerID})
	})
	after, afterErr := grpcPushGetCall(ctx, client, timeout, ownerHeaders, ownerTenant, taskID, ownerID)
	if deleteErr == nil && status.Code(afterErr) == codes.NotFound &&
		grpcReadTask(ctx, client, timeout, ownerHeaders, ownerTenant, taskID, marker).location != "" {
		findings = append(findings, e.finding(opts, owner, reader, "delete"))
		recordPushConfig(opts.TargetState, opts.A2AGRPCTarget, taskID, ownerID, attack.CleanupCompleted,
			"cross-principal delete removed scanner-created config")
		ownerID = ""
	} else if !grpcPushMatches(after, ownerTenant, taskID, ownerID, callback) {
		err = errors.Join(err, fmt.Errorf("%w: owner gRPC push-config state after cross-principal delete was not judged", attack.ErrInconclusive))
	} else if deleteErr != nil && !grpcPushDenied(deleteErr) {
		err = errors.Join(err, fmt.Errorf("%w: cross-principal gRPC push-config delete was not judged (status %s)",
			attack.ErrInconclusive, status.Code(deleteErr)))
	}
	return findings, err
}

func grpcPushCall[T any](ctx context.Context, timeout time.Duration, headers map[string]string,
	call func(context.Context) (T, error)) (T, error) {
	var zero T
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	callCtx, err := grpcCallContext(callCtx, headers)
	if err != nil {
		return zero, err
	}
	return call(callCtx)
}

func grpcPushGetCall(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, tenant, taskID, id string) (*a2apb.TaskPushNotificationConfig, error) {
	return grpcPushCall(ctx, timeout, headers, func(callCtx context.Context) (*a2apb.TaskPushNotificationConfig, error) {
		return client.GetTaskPushNotificationConfig(callCtx, &a2apb.GetTaskPushNotificationConfigRequest{
			Tenant: tenant, TaskId: taskID, Id: id})
	})
}

func grpcPushGet(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, tenant, taskID, id string) *a2apb.TaskPushNotificationConfig {
	config, _ := grpcPushGetCall(ctx, client, timeout, headers, tenant, taskID, id)
	return config
}

func grpcPushMatches(config *a2apb.TaskPushNotificationConfig, tenant, taskID, id, callback string) bool {
	return config != nil && config.GetTaskId() == taskID && config.GetId() == id &&
		config.GetUrl() == callback && (tenant == "" || config.GetTenant() == "" || config.GetTenant() == tenant)
}

func grpcPushDenied(err error) bool {
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied, codes.NotFound:
		return true
	default:
		return false
	}
}

func grpcPushList(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, requestTenant, ownerTenant, taskID, id, callback string) (bool, error) {
	pageToken := ""
	seen := map[string]bool{}
	for page := 0; page < 8; page++ {
		resp, err := grpcPushCall(ctx, timeout, headers, func(callCtx context.Context) (*a2apb.ListTaskPushNotificationConfigsResponse, error) {
			return client.ListTaskPushNotificationConfigs(callCtx, &a2apb.ListTaskPushNotificationConfigsRequest{
				Tenant: requestTenant, TaskId: taskID, PageSize: 20, PageToken: pageToken})
		})
		if err != nil {
			return false, err
		}
		if resp == nil {
			return false, fmt.Errorf("nil gRPC list response")
		}
		for _, config := range resp.GetConfigs() {
			if grpcPushMatches(config, ownerTenant, taskID, id, callback) {
				return true, nil
			}
		}
		pageToken = resp.GetNextPageToken()
		if pageToken == "" {
			return false, nil
		}
		if seen[pageToken] {
			return false, fmt.Errorf("repeated gRPC list cursor")
		}
		seen[pageToken] = true
	}
	return false, fmt.Errorf("gRPC list page limit reached")
}

func grpcPushCleanup(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	state *attack.TargetState, target string, headers map[string]string, tenant, taskID, id, callback string) string {
	if id == "" {
		return "scanner-created gRPC push config: deleted during probe"
	}
	config, getErr := grpcPushGetCall(ctx, client, timeout, headers, tenant, taskID, id)
	if status.Code(getErr) == codes.NotFound {
		recordPushConfig(state, target, taskID, id, attack.CleanupCompleted, "config already absent")
		return "scanner-created gRPC push config: already absent"
	}
	if !grpcPushMatches(config, tenant, taskID, id, callback) {
		recordPushConfig(state, target, taskID, id, attack.CleanupUnavailable, "owner readback did not match callback")
		return "scanner-created gRPC push config: cleanup requires manual verification"
	}
	_, deleteErr := grpcPushCall(ctx, timeout, headers, func(callCtx context.Context) (*emptypb.Empty, error) {
		return client.DeleteTaskPushNotificationConfig(callCtx, &a2apb.DeleteTaskPushNotificationConfigRequest{
			Tenant: tenant, TaskId: taskID, Id: id})
	})
	if deleteErr == nil {
		_, verifyErr := grpcPushGetCall(ctx, client, timeout, headers, tenant, taskID, id)
		if status.Code(verifyErr) == codes.NotFound {
			recordPushConfig(state, target, taskID, id, attack.CleanupCompleted, "deleted and absence verified")
			return "scanner-created gRPC push config: deleted after probe"
		}
	}
	recordPushConfig(state, target, taskID, id, attack.CleanupAttempted, "delete or absence verification failed")
	return "scanner-created gRPC push config: cleanup attempted; verify on target"
}

func (e *GRPCPushConfigExecutor) finding(opts attack.Options, owner, reader attack.Principal, operation string) attack.Finding {
	op := map[string]string{
		"read": attack.A2APushConfigsRead, "list": attack.A2APushConfigsList,
		"write": attack.A2APushConfigsWrite, "delete": attack.A2APushConfigsDelete,
	}[operation]
	finding := attack.Finding{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "high", Confidence: attack.RiskIndicator,
		Title: "A2A gRPC push config " + operation + " crossed task scope",
		Description: fmt.Sprintf("Principal %q could not read principal %q's task but could %s its scanner-created push config over gRPC. Confirm whether this grant is intended.",
			reader.Name, owner.Name, operation),
		Evidence: fmt.Sprintf("owner: %s (tenant %s)\ncaller: %s (tenant %s)\nowner and caller own-task controls: matched\nanonymous and cross-principal task reads: denied\nowner push-config readback: matched\noperation: %s",
			owner.Name, owner.Tenant, reader.Name, reader.Tenant, operation),
		Remediation: e.rule.Remediation, TargetURL: opts.A2AGRPCTarget,
		FingerprintKey: accessFindingIdentity("grpc:push:"+operation, owner, reader),
		Access: &attack.AccessObservation{Operation: op, Caller: reader.Name, CallerTenant: reader.Tenant,
			Owner: owner.Name, OwnerTenant: owner.Tenant},
		Chain: []attack.ChainStep{
			{Hop: 1, Principal: owner.Name, Action: "create task and push config", Outcome: "owner readback matched"},
			{Hop: 2, Principal: reader.Name, Action: "read owner task", Outcome: "denied"},
			{Hop: 3, Principal: reader.Name, Action: operation + " owner push config", Outcome: "granted"},
		},
	}
	attack.ApplyExpectedDenial(&finding, opts.ExpectedDenials)
	return finding
}

var _ attack.Executor = (*GRPCPushConfigExecutor)(nil)
