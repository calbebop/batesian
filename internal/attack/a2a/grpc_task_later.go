package a2a

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/calbebop/batesian/internal/attack"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func grpcLaterStream(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, tenant, taskID string) (grpc.ServerStreamingClient[a2apb.StreamResponse], *a2apb.Task,
	context.CancelFunc, error) {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	callCtx, err := grpcCallContext(callCtx, headers)
	if err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("%w: invalid gRPC subscription metadata", attack.ErrInconclusive)
	}
	stream, err := client.SubscribeToTask(callCtx, &a2apb.SubscribeToTaskRequest{Tenant: tenant, Id: taskID})
	if err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("%w: gRPC later-event subscription did not open", attack.ErrInconclusive)
	}
	first, err := stream.Recv()
	if err != nil || first.GetTask() == nil || first.GetTask().GetId() != taskID ||
		first.GetTask().GetContextId() == "" || proto.Size(first) > maxSubscriptionBytes {
		cancel()
		return nil, nil, nil, fmt.Errorf("%w: gRPC later-event subscription lacked a matching initial task",
			attack.ErrInconclusive)
	}
	switch first.GetTask().GetStatus().GetState() {
	case a2apb.TaskState_TASK_STATE_SUBMITTED, a2apb.TaskState_TASK_STATE_WORKING,
		a2apb.TaskState_TASK_STATE_INPUT_REQUIRED, a2apb.TaskState_TASK_STATE_AUTH_REQUIRED:
	default:
		cancel()
		return nil, nil, nil, fmt.Errorf("%w: gRPC later-event subscription task was not active",
			attack.ErrInconclusive)
	}
	return stream, first.GetTask(), cancel, nil
}

func grpcMarkedEvent(stream grpc.ServerStreamingClient[a2apb.StreamResponse], taskID, contextID, marker string,
	initialBytes int) bool {
	totalBytes := initialBytes
	for event := 1; event < maxSubscriptionEvents; event++ {
		response, err := stream.Recv()
		if err != nil || response == nil {
			return false
		}
		totalBytes += proto.Size(response)
		if totalBytes > maxSubscriptionBytes {
			return false
		}
		body, err := protojson.Marshal(response)
		if err != nil {
			return false
		}
		id, contextIDFromEvent := subscriptionEventIdentity(body)
		if id != taskID || contextIDFromEvent != contextID {
			continue
		}
		var value any
		if json.Unmarshal(body, &value) == nil && eventContainsText(value, marker) {
			return true
		}
	}
	return false
}

func grpcSendLaterUpdate(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration,
	headers map[string]string, tenant, taskID, contextID, marker string) bool {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	callCtx, err := grpcCallContext(callCtx, headers)
	if err != nil {
		return false
	}
	response, err := client.SendMessage(callCtx, &a2apb.SendMessageRequest{
		Tenant: tenant,
		Message: &a2apb.Message{MessageId: strings.ReplaceAll(marker, " ", "-"), TaskId: taskID, ContextId: contextID,
			Role: a2apb.Role_ROLE_USER, Parts: []*a2apb.Part{{Content: &a2apb.Part_Text{Text: marker}}}},
		Configuration: &a2apb.SendMessageConfiguration{ReturnImmediately: true},
	})
	return err == nil && response.GetTask().GetId() == taskID && response.GetTask().GetContextId() == contextID
}

func (e *GRPCTaskAccessExecutor) checkGRPCLaterSubscribe(ctx context.Context, client a2apb.A2AServiceClient,
	timeout time.Duration, target, tenant string, owner, reader attack.Principal,
	ownerHeaders, readerHeaders map[string]string, taskID, initialMarker string) ([]attack.Finding, error) {
	ownerStream, ownerFirst, cancelOwner, err := grpcLaterStream(ctx, client, timeout, ownerHeaders, tenant, taskID)
	if err != nil {
		return nil, err
	}
	defer cancelOwner()
	ownerBody, err := protojson.Marshal(ownerFirst)
	if err != nil {
		return nil, fmt.Errorf("%w: owner gRPC subscription task could not be decoded", attack.ErrInconclusive)
	}
	location, _ := taskMarkerLocation(ownerBody, taskID, initialMarker)
	if location == "" {
		return nil, fmt.Errorf("%w: owner gRPC subscription lost the private task marker", attack.ErrInconclusive)
	}
	contextID := ownerFirst.GetContextId()
	readerStream, readerFirst, cancelReader, err := grpcLaterStream(ctx, client, timeout, readerHeaders, tenant, taskID)
	if err != nil {
		return nil, err
	}
	defer cancelReader()
	if readerFirst.GetContextId() != contextID {
		return nil, fmt.Errorf("%w: second principal's gRPC subscription began in a different context",
			attack.ErrInconclusive)
	}
	readerBody, err := protojson.Marshal(readerFirst)
	if err != nil {
		return nil, fmt.Errorf("%w: second principal's gRPC subscription task could not be decoded",
			attack.ErrInconclusive)
	}
	location, _ = taskMarkerLocation(readerBody, taskID, initialMarker)
	if location != "" {
		return nil, fmt.Errorf("%w: second principal's initial gRPC event changed during the probe",
			attack.ErrInconclusive)
	}

	marker := initialMarker + " later update"
	ownerResult, readerResult := make(chan bool, 1), make(chan bool, 1)
	var readers sync.WaitGroup
	readers.Add(2)
	go func() {
		defer readers.Done()
		ownerResult <- grpcMarkedEvent(ownerStream, taskID, contextID, marker, proto.Size(ownerFirst))
	}()
	go func() {
		defer readers.Done()
		readerResult <- grpcMarkedEvent(readerStream, taskID, contextID, marker, proto.Size(readerFirst))
	}()
	defer func() {
		cancelOwner()
		cancelReader()
		readers.Wait()
	}()
	if !grpcSendLaterUpdate(ctx, client, timeout, ownerHeaders, tenant, taskID, contextID, marker) {
		return nil, fmt.Errorf("%w: owner gRPC follow-up was not confirmed on the same task",
			attack.ErrInconclusive)
	}
	ownerMatched, readerMatched := <-ownerResult, <-readerResult
	if !ownerMatched {
		return nil, fmt.Errorf("%w: owner gRPC subscription did not receive the marked later event",
			attack.ErrInconclusive)
	}
	if !readerMatched {
		return nil, fmt.Errorf("%w: second principal's gRPC subscription did not receive a matching later event",
			attack.ErrInconclusive)
	}
	return []attack.Finding{{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: "high", Confidence: attack.RiskIndicator,
		Title: "A2A gRPC subscription delivered another tenant's task update",
		Description: fmt.Sprintf("Principal %q received a marked update for principal %q's task over gRPC after GetTask denied access. Confirm whether the subscription grant is intended.",
			reader.Name, owner.Name),
		Evidence:    "owner subscription: marked later event received\nanonymous subscription: denied\ncross GetTask: denied\nreader subscription: matching later event received (values omitted)",
		Remediation: e.rule.Remediation, TargetURL: target,
		FingerprintKey: accessFindingIdentity("grpc:subscribe", owner, reader),
	}}, nil
}
