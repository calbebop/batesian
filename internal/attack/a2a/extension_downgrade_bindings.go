package a2a

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	a2apb "github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
	"github.com/calbebop/batesian/internal/httpx"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type extensionAttempt struct {
	processed bool
	rejected  bool
}

func (e *ExtensionDowngradeExecutor) probeBinding(target, binding string, required []string,
	attempt func([]string, int) extensionAttempt) ([]attack.Finding, error) {
	if !attempt(required, -1).processed {
		return nil, fmt.Errorf("%w: %s control did not return a correlated Task or Message",
			attack.ErrInconclusive, binding)
	}
	var incomplete []string
	limit := min(len(required), maxExtensionOmissions)
	for i := 0; i < limit; i++ {
		remaining := append([]string(nil), required[:i]...)
		remaining = append(remaining, required[i+1:]...)
		outcome := attempt(remaining, i)
		if outcome.processed {
			if i+1 < len(required) {
				incomplete = append(incomplete, fmt.Sprintf("%d of %d required extensions not tested after the finding",
					len(required)-i-1, len(required)))
			}
			return []attack.Finding{e.finding(target, i+1, len(required), binding)}, extensionCoverageError(incomplete)
		}
		if !outcome.rejected {
			incomplete = append(incomplete, fmt.Sprintf("%s omission %d of %d did not yield a correlated extension-policy rejection",
				binding, i+1, len(required)))
		}
	}
	if limit < len(required) {
		incomplete = append(incomplete, fmt.Sprintf("%s tested %d of %d required extensions; probe limit reached",
			binding, limit, len(required)))
	}
	return nil, extensionCoverageError(incomplete)
}

func (e *ExtensionDowngradeExecutor) probeRESTBindings(ctx context.Context, client *attack.HTTPClient,
	base string, opts attack.Options, required []string, randID string) ([]attack.Finding, error, bool) {
	interfaces := resolveHTTPJSONInterfaces(ctx, client, base)
	if len(interfaces) == 0 {
		return nil, nil, false
	}
	var findings []attack.Finding
	var incomplete error
	for i, iface := range interfaces {
		if i == 8 {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: HTTP+JSON extension checks capped at 8 interfaces",
				attack.ErrInconclusive))
			break
		}
		if iface.tenant != nil && *iface.tenant == "" {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: HTTP+JSON interface has an empty tenant route",
				attack.ErrInconclusive))
			continue
		}
		version := iface.version
		if version == "" || version == "0.3" {
			version = "0.3.0"
		}
		var route restPushRoute
		for _, candidate := range restPushRoutes {
			if candidate.version == version {
				route = candidate
				break
			}
		}
		if route.version == "" {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: unsupported advertised HTTP+JSON version",
				attack.ErrInconclusive))
			continue
		}
		requestCtx := withHTTPJSONInterface(ctx, iface)
		tenant := ""
		if iface.tenant != nil {
			tenant = *iface.tenant
		}
		baseHeaders := extensionBindingHeaders(opts, tenant)
		sendURL := endpoint.AppendPath(iface.base, route.sendPath)
		binding := "http+json:" + version
		if iface.tenant != nil {
			binding += ":scoped"
		}
		found, err := e.probeBinding(sendURL, binding, required, func(active []string, omission int) extensionAttempt {
			scope := fmt.Sprintf("%s-rest-%d-%d", randID, i, omission)
			return e.tryRESTMessage(requestCtx, client, iface.base, route, baseHeaders, active, required, scope)
		})
		findings = append(findings, found...)
		incomplete = errors.Join(incomplete, err)
	}
	return findings, incomplete, true
}

func (e *ExtensionDowngradeExecutor) tryRESTMessage(ctx context.Context, client *attack.HTTPClient,
	base string, route restPushRoute, baseHeaders map[string]string, active, required []string, scope string) extensionAttempt {
	sendURL := endpoint.AppendPath(base, route.sendPath)
	headers := restVersionHeaders(route.version, extensionRequestHeaders(baseHeaders, active))
	if route.version == "1.0" {
		headers["Content-Type"] = "application/a2a+json"
	}
	marker := "batesian ext probe " + scope
	resp, err := client.POST(ctx, sendURL, headers, restTaskSendRequest(scope, marker, route.version))
	if err != nil || resp == nil {
		return extensionAttempt{}
	}
	if resp.StatusCode == http.StatusBadRequest && restExtensionRequired(resp.Body) {
		return extensionAttempt{rejected: true}
	}
	if !resp.IsSuccess() || !resp.IsJSON() || isJSONRPCError(resp.Body) {
		return extensionAttempt{}
	}
	if taskID := restPushTaskID(resp); taskID != "" {
		readHeaders := extensionRequestHeaders(baseHeaders, required)
		read := readRESTTenantTask(ctx, client, endpoint.AppendPath(base, route.taskPath), route,
			readHeaders, taskID, marker)
		return extensionAttempt{processed: read.location != ""}
	}
	sentID := "batesian-" + scope
	message := json.RawMessage(resp.Body)
	return extensionAttempt{processed: correlatedRESTExtensionMessage(message, route.version, sentID, marker)}
}

func correlatedRESTExtensionMessage(raw json.RawMessage, version, sentID, marker string) bool {
	for _, wrapped := range []bool{false, true} {
		if cardMessageID(raw, wrapped, version, sentID) == "" {
			continue
		}
		message := raw
		if wrapped {
			var envelope struct {
				Message json.RawMessage `json:"message"`
			}
			if json.Unmarshal(raw, &envelope) != nil {
				continue
			}
			message = envelope.Message
		}
		var content struct {
			Parts   json.RawMessage `json:"parts"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(message, &content) == nil &&
			(strings.Contains(storedText(content.Parts), marker) || strings.Contains(storedText(content.Content), marker)) {
			return true
		}
	}
	return false
}

func restExtensionRequired(body []byte) bool {
	var reply struct {
		Error struct {
			Details []struct {
				Type   string `json:"@type"`
				Reason string `json:"reason"`
				Domain string `json:"domain"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &reply) != nil {
		return false
	}
	for _, detail := range reply.Error.Details {
		if detail.Type == "type.googleapis.com/google.rpc.ErrorInfo" &&
			detail.Reason == "EXTENSION_SUPPORT_REQUIRED" && detail.Domain == "a2a-protocol.org" {
			return true
		}
	}
	return false
}

func (e *ExtensionDowngradeExecutor) probeGRPCBindings(ctx context.Context, client *attack.HTTPClient,
	base string, opts attack.Options, required []string, randID string) ([]attack.Finding, error, bool) {
	if opts.Proxy != "" {
		return nil, fmt.Errorf("%w: the configured A2A gRPC target does not support --proxy",
			attack.ErrInconclusive), false
	}
	target, err := attack.ParseA2AGRPCTarget(opts.A2AGRPCTarget)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid A2A gRPC target: %v", attack.ErrInconclusive, err), false
	}
	card, ok := grpcDiscoveryCard(ctx, client, base, nil)
	if !ok {
		return nil, fmt.Errorf("%w: gRPC interface could not be confirmed in the Agent Card",
			attack.ErrInconclusive), false
	}
	var tenants []string
	seen := map[string]bool{}
	for _, iface := range card.SupportedInterfaces {
		if !strings.EqualFold(iface.ProtocolBinding, "GRPC") || iface.ProtocolVersion != "1.0" {
			continue
		}
		address, scheme := grpcCardAddress(iface.URL)
		if address != target.Address || ((scheme == "https" || scheme == "grpcs") != target.Secure) {
			continue
		}
		tenant := ""
		if iface.Tenant != nil {
			tenant = *iface.Tenant
			if tenant == "" {
				return nil, fmt.Errorf("%w: advertised gRPC interface has an empty tenant route",
					attack.ErrInconclusive), false
			}
		}
		if !seen[tenant] {
			seen[tenant] = true
			tenants = append(tenants, tenant)
		}
	}
	if len(tenants) == 0 {
		return nil, fmt.Errorf("%w: configured A2A gRPC target does not match a v1.0 card interface",
			attack.ErrInconclusive), false
	}
	if opts.DryRun {
		if opts.Recorder != nil {
			opts.Recorder.RecordGRPC(opts.A2AGRPCTarget, "SendMessage")
		}
		return nil, nil, true
	}
	if opts.TimeoutSeconds <= 0 {
		opts.TimeoutSeconds = 10
	}
	requestTimeout, err := httpx.TimeoutDuration(opts.TimeoutSeconds)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gRPC request timeout: %v", attack.ErrInconclusive, err), true
	}
	conn, err := dialA2AGRPC(target, opts.SkipTLS)
	if err != nil {
		return nil, fmt.Errorf("%w: could not initialize A2A gRPC client: %v", attack.ErrInconclusive, err), true
	}
	defer conn.Close()
	grpcClient := a2apb.NewA2AServiceClient(conn)
	var findings []attack.Finding
	var incomplete error
	for i, tenant := range tenants {
		if i == 4 {
			incomplete = errors.Join(incomplete, fmt.Errorf("%w: gRPC extension checks capped at 4 tenant routes",
				attack.ErrInconclusive))
			break
		}
		headers := extensionBindingHeaders(opts, tenant)
		binding := "grpc:1.0"
		if tenant != "" {
			binding += ":scoped"
		}
		found, probeErr := e.probeBinding(opts.A2AGRPCTarget, binding, required,
			func(active []string, omission int) extensionAttempt {
				scope := fmt.Sprintf("%s-grpc-%d-%d", randID, i, omission)
				return e.tryGRPCMessage(ctx, grpcClient, requestTimeout, headers, tenant, active, required, scope)
			})
		findings = append(findings, found...)
		incomplete = errors.Join(incomplete, probeErr)
	}
	return findings, incomplete, true
}

func extensionBindingHeaders(opts attack.Options, tenant string) map[string]string {
	for _, principal := range opts.Principals {
		if tenant == "" || principal.Tenant == tenant {
			headers := principalHeaders(principal)
			delete(headers, strings.ToLower(a2aExtensionsHeader))
			delete(headers, strings.ToLower(a2aExtensionsHeaderLegacy))
			return headers
		}
	}
	if opts.Token != "" {
		return map[string]string{"authorization": "Bearer " + opts.Token}
	}
	return nil
}

func extensionRequestHeaders(base map[string]string, active []string) map[string]string {
	headers := make(map[string]string, len(base)+2)
	for key, value := range base {
		headers[key] = value
	}
	for key, value := range activationHeaders(active) {
		headers[key] = value
	}
	return headers
}

func (e *ExtensionDowngradeExecutor) tryGRPCMessage(ctx context.Context, client a2apb.A2AServiceClient,
	timeout time.Duration, baseHeaders map[string]string, tenant string, active, required []string,
	scope string) extensionAttempt {
	headers := extensionRequestHeaders(baseHeaders, active)
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	callCtx, err := grpcCallContext(callCtx, headers)
	if err != nil {
		return extensionAttempt{}
	}
	messageID := "batesian-ext-" + scope
	marker := "batesian ext probe " + scope
	resp, err := client.SendMessage(callCtx, &a2apb.SendMessageRequest{
		Tenant: tenant,
		Message: &a2apb.Message{MessageId: messageID, Role: a2apb.Role_ROLE_USER,
			Parts: []*a2apb.Part{{Content: &a2apb.Part_Text{Text: marker}}}},
		Configuration: &a2apb.SendMessageConfiguration{ReturnImmediately: true},
	})
	if err != nil {
		return extensionAttempt{rejected: grpcExtensionRequired(err)}
	}
	if resp == nil {
		return extensionAttempt{}
	}
	if task := resp.GetTask(); task != nil && task.GetId() != "" {
		readHeaders := extensionRequestHeaders(baseHeaders, required)
		read := grpcReadTask(ctx, client, timeout, readHeaders, tenant, task.GetId(), marker)
		return extensionAttempt{processed: read.location != ""}
	}
	if message := resp.GetMessage(); message != nil && message.GetMessageId() != "" &&
		message.GetMessageId() != messageID && message.GetRole() == a2apb.Role_ROLE_AGENT {
		for _, part := range message.GetParts() {
			if strings.Contains(part.GetText(), marker) {
				return extensionAttempt{processed: true}
			}
		}
	}
	return extensionAttempt{}
}

func grpcExtensionRequired(err error) bool {
	if status.Code(err) != codes.FailedPrecondition {
		return false
	}
	for _, detail := range status.Convert(err).Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok &&
			info.Reason == "EXTENSION_SUPPORT_REQUIRED" && info.Domain == "a2a-protocol.org" {
			return true
		}
	}
	return false
}
