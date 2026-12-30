package a2a

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/calbebop/batesian/internal/attack"
	endpointpkg "github.com/calbebop/batesian/internal/endpoint"
	"github.com/calbebop/batesian/internal/oob"
)

// PushCallbackAuthExecutor checks whether task notifications carry the
// configured webhook authentication credentials.
type PushCallbackAuthExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("a2a-push-callback-auth", func(rc attack.RuleContext) attack.Executor { return NewPushCallbackAuthExecutor(rc) })
}

func NewPushCallbackAuthExecutor(r attack.RuleContext) *PushCallbackAuthExecutor {
	return &PushCallbackAuthExecutor{rule: r}
}

func (e *PushCallbackAuthExecutor) Execute(ctx context.Context, target string, opts attack.Options) (findings []attack.Finding, err error) {
	ctx = withTenantRouting(ctx)
	vars := attack.NewVars(target, opts.OOBListenerURL)

	listenerURL := opts.OOBListenerURL
	var listener *oob.Listener
	if listenerURL == "" {
		if opts.DryRun {
			listenerURL = attack.DryRunOOBPlaceholderURL
		} else {
			listener = oob.New()
			var err error
			listenerURL, err = listener.Start()
			if err != nil {
				return nil, fmt.Errorf("push-callback-auth: starting OOB listener: %w", err)
			}
			defer func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = listener.Stop(stopCtx)
			}()
		}
		vars = attack.NewVars(target, listenerURL)
	}
	if listener != nil {
		listener.ExpectMarker("/batesian-oob-" + vars.RandID)
	}

	client := attack.NewHTTPClient(opts, vars)
	var registration *pushRegistration
	registrationCtx := ctx
	defer func() {
		if line := registration.finish(registrationCtx, client, opts.TargetState, opts.OOBListenerURL != ""); line != "" {
			for i := range findings {
				findings[i].Evidence += "\n" + line
			}
		}
	}()
	endpoint, endpointOK := resolveA2AEndpoint(ctx, attack.NewUnauthHTTPClient(opts, vars), vars.BaseURL)
	reached := false

	// Keep the callback marker, optional token, and Bearer credential distinct.
	callbackMarker := "batesian-oob-" + vars.RandID
	callbackURL := listenerURL + "/" + callbackMarker
	token := "batesian-token-" + vars.RandID
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("push-callback-auth: generating webhook credential: %w", err)
	}
	credential := hex.EncodeToString(secret)
	a2aHeaders := map[string]string{"A2A-Version": "1.0"}
	sendID := "batesian-sm-" + vars.RandID
	pushID := "batesian-push-" + vars.RandID
	legacyID := "batesian-" + vars.RandID
	setID := "batesian-set-" + vars.RandID

	var obs pushSetupObservation
	credentialed := client.PresentsCredential(endpoint)
	taskAccepted := false
	registrationConfirmed := false
	acceptedBinding := ""
	acceptedTaskID := ""
	defer func() {
		if taskAccepted {
			err = errors.Join(err, obs.partialErr())
		}
	}()

	// v1.0: create a task, then register its push configuration.
	sendResp, err := client.POST(ctx, endpoint, a2aHeaders, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      sendID,
		"method":  "SendMessage",
		"params": map[string]interface{}{
			"configuration": map[string]interface{}{"returnImmediately": true},
			"message": map[string]interface{}{
				"role":      1,
				"parts":     []interface{}{map[string]string{"text": "ping"}},
				"messageId": "batesian-" + vars.RandID,
			},
		},
	})
	if err == nil && sendResp != nil && sendResp.StatusCode != 404 {
		reached = true
	}
	taskID := pushTaskReplyID(sendResp, sendID)
	if err != nil || taskID == "" {
		obs.observe(pushTaskSetupOutcome("creating a task to attach a push config to", endpoint, credentialed, sendResp, sendID))
	}
	if err == nil && taskID != "" {
		pushResp, pushErr := client.POST(ctx, endpoint, a2aHeaders, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      pushID,
			"method":  "CreateTaskPushNotificationConfig",
			"params": map[string]interface{}{
				"taskId": taskID,
				"id":     "batesian-" + vars.RandID,
				"url":    callbackURL,
				"token":  token,
				"authentication": map[string]string{
					"scheme": "Bearer", "credentials": credential,
				},
			},
		})
		if pushErr == nil && pushRegistrationReplyAccepted(pushResp, pushID, "CreateTaskPushNotificationConfig", taskID, callbackURL) {
			taskAccepted = true
			registrationConfirmed = true
			acceptedBinding = "JSONRPC/v1.0-CreateTaskPushNotificationConfig"
			acceptedTaskID = taskID
			registration = newPushRegistration(endpoint, taskID, "1.0", callbackURL, pushResp, false)
		} else {
			obs.observe(pushRegistrationOutcome("CreateTaskPushNotificationConfig", pushResp, pushID, taskID, callbackURL))
		}
	}

	// Attempt 2: v0.3 wire - inline configuration on message/send, plus the
	// explicit set call for servers that ignore the inline form.
	if !taskAccepted {
		sendResp2, err2 := client.POST(ctx, endpoint, map[string]string{}, buildV03AuthSendRequest(callbackURL, token, credential, vars.RandID))
		if err2 == nil && sendResp2 != nil && sendResp2.StatusCode != 404 {
			reached = true
		}
		taskID := pushTaskReplyID(sendResp2, legacyID)
		if err2 != nil || taskID == "" {
			obs.observe(pushTaskSetupOutcome("creating a task on the v0.3 wire", endpoint, credentialed, sendResp2, legacyID))
		}
		if err2 == nil && taskID != "" {
			taskAccepted = true
			acceptedBinding = "JSONRPC/v0.3-message-send"
			acceptedTaskID = taskID
			recordPossiblePushConfig(opts.TargetState, endpoint, taskID)
			setResp, setErr := client.POST(ctx, endpoint, map[string]string{}, map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      setID,
				"method":  "tasks/pushNotificationConfig/set",
				"params": map[string]interface{}{
					"taskId": taskID,
					"pushNotificationConfig": map[string]interface{}{
						"id":    "batesian-" + vars.RandID,
						"url":   callbackURL,
						"token": token,
						"authentication": map[string]interface{}{
							"schemes": []string{"Bearer"}, "credentials": credential,
						},
					},
				},
			})
			if setErr == nil && pushRegistrationReplyAccepted(setResp, setID, "tasks/pushNotificationConfig/set", taskID, callbackURL) {
				registrationConfirmed = true
				acceptedBinding = "JSONRPC/v0.3-pushNotificationConfig-set"
				registration = newPushRegistration(endpoint, taskID, "0.3.0", callbackURL, setResp, false)
			} else {
				obs.observe(pushRegistrationOutcome("tasks/pushNotificationConfig/set", setResp, setID, taskID, callbackURL))
			}
		}
	}

	// Attempt 3: HTTP+JSON binding, driven only where the card advertises one.
	if !taskAccepted {
		for _, iface := range resolveHTTPJSONInterfaces(ctx, client, vars.BaseURL) {
			restBase := iface.base
			ctx := withHTTPJSONInterface(ctx, iface)
			for _, route := range restPushRoutes {
				headers := restVersionHeaders(route.version, nil)
				sendURL := endpointpkg.AppendPath(restBase, route.sendPath)
				sendResp3, err3 := client.POST(ctx, sendURL, headers,
					restTaskSendRequest(vars.RandID, "ping", route.version))
				if err3 == nil && sendResp3 != nil && sendResp3.StatusCode != 404 {
					reached = true
				}
				taskID := ""
				if err3 == nil {
					taskID = restPushTaskID(sendResp3)
				}
				if taskID != "" {
					cfgURL := endpointpkg.AppendPath(restBase, route.configPath(taskID))
					cfgResp, cfgErr := client.POST(ctx, cfgURL, headers,
						restPushConfigRequest(taskID, callbackURL, token, credential, vars.RandID, route.version))
					if cfgErr == nil && restPushRegistrationReplyAccepted(cfgResp, taskID, callbackURL, route.version) {
						taskAccepted = true
						registrationConfirmed = true
						acceptedBinding = "HTTP+JSON/" + route.version + "-pushNotificationConfigs"
						acceptedTaskID = taskID
						registration = newPushRegistration(cfgURL, taskID, route.version, callbackURL, cfgResp, true)
						registrationCtx = ctx
					} else {
						obs.observe(restPushRegistrationOutcome("HTTP+JSON/"+route.version+" pushNotificationConfigs",
							cfgResp, taskID, callbackURL, route.version))
					}
				} else {
					obs.observe(classifyRESTPushTaskSetup("creating a task on the HTTP+JSON/"+route.version+" wire",
						sendURL, client.PresentsCredential(sendURL), sendResp3))
				}
				if taskAccepted {
					break
				}
			}
			if taskAccepted {
				break
			}
		}
	}
	if !taskAccepted && listener != nil {
		inlineID := "batesian-sm-inline-" + vars.RandID
		inlineResp, inlineErr := client.POST(ctx, endpoint, a2aHeaders,
			buildV1InlineSendRequest(callbackURL, token, credential, vars.RandID))
		if inlineErr == nil && inlineResp != nil && inlineResp.StatusCode != 404 {
			reached = true
		}
		inlineTaskID := pushTaskReplyID(inlineResp, inlineID)
		if inlineErr == nil && inlineTaskID != "" {
			taskAccepted = true
			acceptedBinding = "JSONRPC/v1.0-SendMessage-inline"
			acceptedTaskID = inlineTaskID
			recordPossiblePushConfig(opts.TargetState, endpoint, inlineTaskID)
		} else {
			obs.observe(pushTaskSetupOutcome("sending a task with inline push configuration", endpoint,
				credentialed, inlineResp, inlineID))
		}
	}

	if !taskAccepted {
		if !reached {
			return nil, attack.ErrInconclusive
		}
		if err := notTestableGiven(ctx, client, vars.BaseURL, endpointOK); err != nil {
			return nil, err
		}
		return nil, obs.err()
	}

	// The registration was accepted. What the rule has to say depends entirely
	// on what the callback carried - or on whether one can be observed at all.
	if listener == nil {
		if opts.DryRun {
			// A dry run sends nothing and observes nothing; the recorded plan
			// already shows the callback request.
			return nil, nil
		}
		if !registrationConfirmed {
			return nil, fmt.Errorf("%w: inline push registration was not confirmed and delivery was not observed", attack.ErrInconclusive)
		}
		credentialHash := sha256.Sum256([]byte(credential))
		return []attack.Finding{{
			RuleID:     e.rule.ID,
			RuleName:   e.rule.Name,
			Severity:   "info",
			Confidence: attack.RiskIndicator,
			Title:      "A2A push config accepted with webhook authentication; manual verification required",
			Description: fmt.Sprintf(
				"The agent accepted a push config via %s. Check your OOB collector for a task "+
					"notification with marker %s. Compare the SHA-256 of its Bearer credential with the fingerprint in evidence.",
				acceptedBinding, callbackMarker),
			Evidence:    fmt.Sprintf("registration binding: %s\ncallback marker: %s\ncallback URL and task ID omitted\nexpected bearer credential SHA-256: %x", acceptedBinding, callbackMarker, credentialHash),
			Remediation: e.rule.Remediation,
			TargetURL:   target,
		}}, nil
	}

	deadline := time.Now().Add(10 * time.Second)
	var cb *oob.Callback
	for time.Until(deadline) > 0 {
		candidate, received := listener.WaitForMarker(ctx, time.Until(deadline), "/batesian-oob-"+vars.RandID)
		if !received {
			break
		}
		if isTaskNotification(candidate, acceptedTaskID) {
			cb = candidate
			break
		}
	}
	if cb == nil {
		return nil, fmt.Errorf("%w: no matching task notification reached the listener within 10s", attack.ErrInconclusive)
	}

	authz := callbackHeader(cb, "Authorization")
	if bearerCredentialPresent(authz, credential) {
		return nil, nil
	}

	evidence := fmt.Sprintf(
		"registration binding: %s\ntask ID omitted\ncallback received: %s (matched task and marker; URL omitted)\n"+
			"Authorization header present: %s\nconfigured Bearer credential matched: no",
		acceptedBinding, cb.Method, yesNo(authz != ""))

	return []attack.Finding{{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      "A2A push notification sent without configured webhook authentication",
		Description: fmt.Sprintf(
			"The agent at %s accepted a push config with Bearer authentication, then sent a task "+
				"notification without the configured credential (binding: %s). A receiver expecting "+
				"that credential cannot authenticate the notification.",
			target, acceptedBinding),
		Evidence:    evidence,
		Remediation: e.rule.Remediation,
		TargetURL:   target,
	}}, nil
}

func buildV03AuthSendRequest(callbackURL, token, credential, randID string) map[string]interface{} {
	request := buildV03SendRequest(callbackURL, token, randID)
	params := request["params"].(map[string]interface{})
	config := params["configuration"].(map[string]interface{})
	config["pushNotificationConfig"] = map[string]interface{}{
		"url": callbackURL, "token": token,
		"authentication": map[string]interface{}{
			"schemes": []string{"Bearer"}, "credentials": credential,
		},
	}
	return request
}

func isTaskNotification(cb *oob.Callback, taskID string) bool {
	if cb == nil || cb.Method != http.MethodPost || taskID == "" {
		return false
	}
	var body struct {
		Kind   string `json:"kind"`
		ID     string `json:"id"`
		TaskID string `json:"taskId"`
		Task   struct {
			ID string `json:"id"`
		} `json:"task"`
		StatusUpdate struct {
			TaskID string `json:"taskId"`
		} `json:"statusUpdate"`
		ArtifactUpdate struct {
			TaskID string `json:"taskId"`
		} `json:"artifactUpdate"`
		Message struct {
			TaskID string `json:"taskId"`
		} `json:"message"`
		Status json.RawMessage `json:"status"`
	}
	if json.Unmarshal(cb.Body, &body) != nil {
		return false
	}
	if body.Task.ID == taskID || body.StatusUpdate.TaskID == taskID ||
		body.ArtifactUpdate.TaskID == taskID || body.Message.TaskID == taskID {
		return true
	}
	return body.TaskID == taskID && (body.Kind == "status-update" || body.Kind == "artifact-update") ||
		body.ID == taskID && (body.Kind == "task" || len(body.Status) > 0)
}

func bearerCredentialPresent(header, credential string) bool {
	parts := strings.Fields(header)
	return len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && parts[1] == credential
}

// callbackHeader reads a single header value case-insensitively off a
// captured callback.
func callbackHeader(cb *oob.Callback, name string) string {
	for k, vals := range cb.Headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
