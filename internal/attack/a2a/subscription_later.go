package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
	"github.com/calbebop/batesian/internal/sse"
)

const (
	maxSubscriptionBytes  = 1 << 20
	maxSubscriptionEvents = 32
)

type laterSubscription struct {
	body io.ReadCloser
	read *sse.Reader
	id   string
}

func (s *laterSubscription) close() { _ = s.body.Close() }

func (s *laterSubscription) next() (json.RawMessage, error) {
	event, err := s.read.Next()
	if err != nil {
		return nil, err
	}
	if s.id == "" {
		var value map[string]json.RawMessage
		if json.Unmarshal([]byte(event.Data), &value) != nil || len(value) != 1 {
			return nil, errors.New("subscription event was malformed")
		}
		return json.RawMessage(event.Data), nil
	}
	result, _, failed, valid := discoveryResponse([]byte(event.Data), s.id)
	if !valid || failed {
		return nil, errors.New("subscription event was uncorrelated or unsuccessful")
	}
	return result, nil
}

func (e *SubscriptionScopeExecutor) openLaterSubscription(ctx context.Context, client *attack.HTTPClient,
	endpoint string, headers map[string]string, taskID, method string, v1 bool, requestID string) (*laterSubscription, subscriptionOutcome) {
	resp, err := client.POSTStream(ctx, endpoint, pushBindingHeaders(headers, v1), map[string]interface{}{
		"jsonrpc": "2.0", "id": requestID, "method": method,
		"params": map[string]interface{}{"id": taskID},
	})
	return boundedSubscription(resp, err, requestID)
}

func (e *SubscriptionScopeExecutor) openLaterREST(ctx context.Context, client *attack.HTTPClient,
	subscribeURL string, headers map[string]string, taskID, version string) (*laterSubscription, subscriptionOutcome) {
	requestHeaders := restVersionHeaders(version, headers)
	requestHeaders["Accept"] = "text/event-stream"
	body := map[string]string{"id": taskID}
	if version != "1.0" {
		body = map[string]string{"name": "tasks/" + taskID}
	} else {
		requestHeaders["Content-Type"] = "application/a2a+json"
	}
	resp, err := client.POSTStream(ctx, subscribeURL, requestHeaders, body)
	return boundedSubscription(resp, err, "")
}

func boundedSubscription(resp *http.Response, err error, requestID string) (*laterSubscription, subscriptionOutcome) {
	if err != nil || resp == nil {
		return nil, subscriptionUnknown
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, subscriptionDenied
	}
	if resp.StatusCode == http.StatusMethodNotAllowed {
		_ = resp.Body.Close()
		return nil, subscriptionUnsupported
	}
	mediaType, _, mediaErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || mediaErr != nil || !strings.EqualFold(mediaType, "text/event-stream") {
		_ = resp.Body.Close()
		return nil, subscriptionUnknown
	}
	bounded := io.LimitReader(resp.Body, maxSubscriptionBytes)
	return &laterSubscription{body: resp.Body, read: sse.NewReaderSize(bounded, maxSubscriptionBytes), id: requestID}, subscriptionData
}

func subscriptionEventIdentity(result json.RawMessage) (string, string) {
	var envelope struct {
		TaskID    string `json:"taskId"`
		ID        string `json:"id"`
		ContextID string `json:"contextId"`
		Task      *struct {
			ID        string `json:"id"`
			ContextID string `json:"contextId"`
		} `json:"task"`
		StatusUpdate *struct {
			TaskID    string `json:"taskId"`
			ContextID string `json:"contextId"`
		} `json:"statusUpdate"`
		ArtifactUpdate *struct {
			TaskID    string `json:"taskId"`
			ContextID string `json:"contextId"`
		} `json:"artifactUpdate"`
	}
	if json.Unmarshal(result, &envelope) != nil {
		return "", ""
	}
	switch {
	case envelope.Task != nil:
		return envelope.Task.ID, envelope.Task.ContextID
	case envelope.StatusUpdate != nil:
		return envelope.StatusUpdate.TaskID, envelope.StatusUpdate.ContextID
	case envelope.ArtifactUpdate != nil:
		return envelope.ArtifactUpdate.TaskID, envelope.ArtifactUpdate.ContextID
	case envelope.TaskID != "":
		return envelope.TaskID, envelope.ContextID
	default:
		return envelope.ID, envelope.ContextID
	}
}

func eventContainsText(value any, marker string) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "text" {
				if text, ok := child.(string); ok && strings.Contains(text, marker) {
					return true
				}
			}
			if eventContainsText(child, marker) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if eventContainsText(child, marker) {
				return true
			}
		}
	}
	return false
}

func (s *laterSubscription) waitForMarker(taskID, contextID, marker string) bool {
	for i := 1; i < maxSubscriptionEvents; i++ {
		result, err := s.next()
		if err != nil {
			return false
		}
		id, context := subscriptionEventIdentity(result)
		if id != taskID || context != contextID {
			continue
		}
		var value any
		if json.Unmarshal(result, &value) == nil && eventContainsText(value, marker) {
			return true
		}
	}
	return false
}

func (e *SubscriptionScopeExecutor) laterJSONRPC(ctx context.Context, endpoint, taskID, contextID, randID string,
	v1 bool, method string, owner, other attack.Principal, clientA, clientB *attack.HTTPClient) ([]attack.Finding, error) {
	return e.observeLater(endpoint, taskID, contextID, randID, "GetTask", method, owner, other, clientA, clientB,
		func(client *attack.HTTPClient, headers map[string]string, requestID string) (*laterSubscription, subscriptionOutcome) {
			return e.openLaterSubscription(ctx, client, endpoint, headers, taskID, method, v1, requestID)
		},
		func(marker string) bool {
			return e.sendLaterUpdate(ctx, clientA, endpoint, owner.Headers, taskID, contextID, marker, v1)
		})
}

func (e *SubscriptionScopeExecutor) observeLater(target, taskID, contextID, randID,
	readMethod, method string, owner, other attack.Principal, clientA, clientB *attack.HTTPClient,
	open func(*attack.HTTPClient, map[string]string, string) (*laterSubscription, subscriptionOutcome),
	update func(string) bool) ([]attack.Finding, error) {
	ownerID := "batesian-later-" + randID + "-owner"
	otherID := "batesian-later-" + randID + "-other"
	ownerStream, ownerState := open(clientA, owner.Headers, ownerID)
	if ownerState != subscriptionData {
		return nil, fmt.Errorf("%w: owner later-event stream did not open", attack.ErrInconclusive)
	}
	defer ownerStream.close()
	ownerFirst, err := ownerStream.next()
	if err != nil {
		return nil, fmt.Errorf("%w: owner later-event stream had no initial event", attack.ErrInconclusive)
	}
	if id, context := subscriptionEventIdentity(ownerFirst); id != taskID || context != contextID {
		return nil, fmt.Errorf("%w: owner later-event stream began with an unrelated task", attack.ErrInconclusive)
	}
	otherStream, otherState := open(clientB, other.Headers, otherID)
	if otherState == subscriptionDenied {
		return nil, nil
	}
	if otherState != subscriptionData {
		return nil, fmt.Errorf("%w: second principal's later-event stream did not open", attack.ErrInconclusive)
	}
	defer otherStream.close()
	if _, err := otherStream.next(); err != nil {
		return nil, fmt.Errorf("%w: second principal's later-event stream had no initial event", attack.ErrInconclusive)
	}

	marker := "batesian-later-update-" + randID
	ownerResult := make(chan bool, 1)
	otherResult := make(chan bool, 1)
	var readers sync.WaitGroup
	readers.Add(2)
	go func() { defer readers.Done(); ownerResult <- ownerStream.waitForMarker(taskID, contextID, marker) }()
	go func() { defer readers.Done(); otherResult <- otherStream.waitForMarker(taskID, contextID, marker) }()
	defer func() {
		ownerStream.close()
		otherStream.close()
		readers.Wait()
	}()
	if !update(marker) {
		return nil, fmt.Errorf("%w: owner task update was not confirmed", attack.ErrInconclusive)
	}
	owned, crossed := <-ownerResult, <-otherResult
	if !owned {
		return nil, fmt.Errorf("%w: owner did not receive the marked later event", attack.ErrInconclusive)
	}
	if !crossed {
		return nil, fmt.Errorf("%w: second principal's later-event stream was incomplete or unmarked", attack.ErrInconclusive)
	}
	finding := e.finding(target, owner, other, readMethod, method)
	finding.Title = "A2A subscription delivered another principal's task update"
	finding.Evidence = fmt.Sprintf("owner: marked later event received\nother principal: %s denied; matching later event received (values omitted)", readMethod)
	return []attack.Finding{finding}, nil
}

func (e *SubscriptionScopeExecutor) sendLaterUpdate(ctx context.Context, client *attack.HTTPClient,
	endpoint string, headers map[string]string, taskID, contextID, marker string, v1 bool) bool {
	method := "message/send"
	role := any("user")
	part := map[string]string{"kind": "text", "text": marker}
	if v1 {
		method = "SendMessage"
		role = 1
		part = map[string]string{"text": marker}
	}
	requestID := "batesian-later-send-" + marker
	resp, err := client.POST(ctx, endpoint, pushBindingHeaders(headers, v1), map[string]any{
		"jsonrpc": "2.0", "id": requestID, "method": method,
		"params": map[string]any{
			"configuration": map[string]any{"returnImmediately": true},
			"message": map[string]any{
				"role": role, "parts": []any{part}, "messageId": marker,
				"taskId": taskID, "contextId": contextID,
			},
		},
	})
	if err != nil || resp == nil || !resp.IsSuccess() {
		return false
	}
	result, _, failed, valid := discoveryResponse(resp.Body, requestID)
	if !valid || failed {
		return false
	}
	id, context := subscriptionEventIdentity(result)
	return id == taskID && context == contextID
}

func (e *SubscriptionScopeExecutor) laterREST(ctx context.Context, base, subscribeURL string, route restPushRoute,
	taskID, contextID, randID string, owner, other attack.Principal,
	clientA, clientB *attack.HTTPClient) ([]attack.Finding, error) {
	readMethod, method := "GET /tasks/{id}", "POST /tasks/{id}:subscribe"
	if route.version != "1.0" {
		readMethod, method = "GET /v1/tasks/{id}", "POST /v1/tasks/{id}:subscribe"
	}
	return e.observeLater(base, taskID, contextID, randID, readMethod, method, owner, other, clientA, clientB,
		func(client *attack.HTTPClient, headers map[string]string, _ string) (*laterSubscription, subscriptionOutcome) {
			return e.openLaterREST(ctx, client, subscribeURL, headers, taskID, route.version)
		},
		func(marker string) bool {
			return e.sendLaterRESTUpdate(ctx, clientA, endpoint.AppendPath(base, route.sendPath), owner.Headers,
				taskID, contextID, marker, route.version)
		})
}

func (e *SubscriptionScopeExecutor) sendLaterRESTUpdate(ctx context.Context, client *attack.HTTPClient,
	sendURL string, headers map[string]string, taskID, contextID, marker, version string) bool {
	body := restTaskSendRequest(marker, marker, version)
	message := body["message"].(map[string]interface{})
	message["taskId"] = taskID
	message["contextId"] = contextID
	requestHeaders := restVersionHeaders(version, headers)
	if version == "1.0" {
		requestHeaders["Content-Type"] = "application/a2a+json"
	}
	resp, err := client.POST(ctx, sendURL, requestHeaders, body)
	if err != nil || resp == nil || !resp.IsSuccess() || !resp.IsJSON() || isJSONRPCError(resp.Body) {
		return false
	}
	id, context := subscriptionEventIdentity(resp.Body)
	return id == taskID && context == contextID
}
