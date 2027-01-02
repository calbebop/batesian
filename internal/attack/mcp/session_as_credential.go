package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// SessionAsCredentialExecutor checks whether an issued session ID authorizes
// a request without the credential that opened it.
type SessionAsCredentialExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-session-as-credential", func(rc attack.RuleContext) attack.Executor {
		return NewSessionAsCredentialExecutor(rc)
	})
}

func NewSessionAsCredentialExecutor(r attack.RuleContext) *SessionAsCredentialExecutor {
	return &SessionAsCredentialExecutor{rule: r}
}

func (e *SessionAsCredentialExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	// A credential is the premise: the rule asks whether a session id can stand in
	// for one, which cannot be asked without a working credential to compare
	// against. Reporting clean without one would claim the server was tested.
	token := credentialFor(opts)
	if token == "" {
		return nil, fmt.Errorf("%w: this rule needs one working credential, to establish a session "+
			"that a later request can then present without it; pass --token or a principal",
			attack.ErrInconclusive)
	}

	vars := attack.NewVars(target, opts.OOBListenerURL)
	// No ambient token: every request here states its own credentials, because the
	// whole measurement is which requests carry one.
	client := attack.NewUnauthHTTPClient(opts, vars)

	authed := map[string]string{"Authorization": "Bearer " + token}

	// Why no candidate could be exercised. The credential is this rule's premise, so
	// the most likely failure is that the one it was given is not accepted, and
	// saying "could not reach a testable endpoint" about a server that answered and
	// refused it sends the operator to the wrong place.
	var observed initObservation
	// The first failed check at an endpoint whose credentialed handshake worked. A
	// later candidate's result must not hide it.
	var incomplete string
	var partial []attack.Finding
	unfinished := func(format, ep string) {
		if incomplete == "" {
			incomplete = fmt.Sprintf(format, ep)
		}
	}
	findings, err := probeCandidates(vars.BaseURL, func(ep string) ([]attack.Finding, bool) {
		// Step 1: handshake with the credential and capture the session id.
		session, ok, resp := e.initialize(ctx, client, ep, authed)
		defer closeProbeSession(ctx, client, ep, resp, token, latestStable)
		if !ok {
			if resp != nil {
				observed.observe(classifyInitFailure(ep, true, resp))
			}
			return nil, false // not a reachable MCP endpoint
		}
		if session.SessionID == "" {
			// Stateless, or a 2026-07-28 server, which removed protocol-level
			// sessions. There is no session id to misuse.
			return nil, true
		}
		if !e.initialized(ctx, client, ep, session, authed) {
			unfinished(
				"the credentialed initialized notification at %s did not complete", ep)
			return nil, false
		}

		// Step 2: the session must actually work when presented with the credential,
		// or there is nothing to strip.
		v, baseline := e.toolsList(ctx, client, ep, session, authed, listAuthOnly)
		if v != accessGranted {
			if v == accessUndetermined {
				unfinished(
					"the credentialled call presenting the server's own session id at %s returned "+
						"neither a tool listing nor a refusal, so the session was never shown to work and "+
						"there was nothing to strip", ep)
				return nil, false
			}
			// accessRefused: the credentialed call was refused. The premise that
			// the credential works on this surface was never established, so the
			// session-only test could not run. Reporting clean here claimed the
			// server was tested when it was not; the operator's credential may
			// simply be stale or lack the right scope for this surface.
			unfinished(
				"the credentialed tools/list at %s was refused, so the credential was "+
					"never shown to work and the session-only test could not run", ep)
			return nil, false
		}

		// Step 3: control. Does this server implement authorization at all? The
		// requirement is conditional on that, so it has to be established rather than
		// assumed.
		//
		// Measured against the official MCP C# SDK's stateful sample, which has no
		// authorization: it demands a session id for every non-initialize request and
		// answers one without it with -32000 "A new session can only be created by an
		// initialize request". So a request lacking a session is refused for SESSION
		// reasons, and the later controls cannot tell that apart from a refusal for
		// missing credentials. Every one of them passed and the rule reported a
		// false positive on a server that authenticates nothing.
		//
		// An anonymous handshake settles it, but the handshake alone does not: plenty
		// of servers leave initialize ungated and authorize the calls that follow, and
		// reading an open handshake as "no authorization" would suppress exactly the
		// servers this rule exists to find. What answers the question is whether the
		// session the anonymous caller was given can then call tools/list.
		var anonSession mcpSession
		s, anonOK, anonResp := e.initialize(ctx, client, ep, nil)
		defer closeProbeSession(ctx, client, ep, anonResp, "", latestStable)
		if anonOK {
			anonSession = s
			if anonSession.SessionID == "" {
				unfinished("the anonymous handshake at %s issued no session id, "+
					"so the authentication control could not be compared", ep)
				return nil, false
			}
			if !e.initialized(ctx, client, ep, anonSession, nil) {
				unfinished(
					"the anonymous initialized notification at %s did not complete", ep)
				return nil, false
			}
			v, _ := e.toolsList(ctx, client, ep, anonSession, nil, listAnonymousAuth)
			switch v {
			case accessGranted:
				// Anonymous list access does not prove session-based authentication.
				return nil, true
			case accessUndetermined:
				unfinished(
					"the anonymous-session control at %s returned neither a tool listing nor a refusal, so "+
						"whether this server authorizes anything could not be established", ep)
				return nil, false
			}
			// The anonymous session was refused while the credentialed one was
			// accepted, on the same call with the same headers. That is the asymmetry
			// this rule reports, and it is stronger evidence than the never-issued-id
			// control below: both ids were minted by this server, and the only
			// difference between them is the credential presented when they were
			// opened.
		} else if sessionBackendFailure(anonResp) || classifyAuthAccess(anonResp, nil, 1) != accessRefused {
			unfinished(
				"the anonymous initialize control at %s returned neither a matching result nor an authorization refusal, so whether this server enforces authorization could not be established", ep)
			return nil, false
		}

		// Step 4: control. No session, no credential. A server that answers this is
		// open on the surface under test, so a later success cannot be attributed to
		// the session id.
		var controlIncomplete string
		noSession := session
		noSession.SessionID = ""
		v, _ = e.toolsList(ctx, client, ep, noSession, nil, listSessionOrAuth)
		switch v {
		case accessGranted:
			return nil, true
		case accessUnknownError:
			controlIncomplete = "the no-session no-credential control at %s returned an unrecognized error"
		case accessUndetermined:
			unfinished(
				"the no-session no-credential control at %s returned neither a tool listing nor a "+
					"refusal, so whether this surface is simply open could not be established",
				ep)
			return nil, false
		}

		// Step 5: control. A random never-issued session id, no credential. A server
		// that accepts this treats the presence of the header as authorization, so the
		// issued id was not what decided it.
		bogus := "batesian-never-issued-" + vars.RandID
		bogusSession := session
		bogusSession.SessionID = bogus
		v, _ = e.toolsList(ctx, client, ep, bogusSession, nil, listSessionOrAuth)
		switch v {
		case accessGranted:
			return nil, true
		case accessUndetermined:
			if controlIncomplete == "" {
				controlIncomplete = "the never-issued session-id control at %s returned neither a tool listing nor a refusal, " +
					"so whether the server accepts any session id could not be established"
			}
		}

		// Step 6: the real session id, no credential.
		v, stripped := e.toolsList(ctx, client, ep, session, nil, listAuthOnly)
		switch v {
		case accessRefused:
			return nil, true // the session carries no authority: secure
		case accessUndetermined:
			if controlIncomplete != "" {
				unfinished(controlIncomplete, ep)
			}
			unfinished(
				"the credential-stripped call presenting the real session id at %s returned neither "+
					"a tool listing nor a refusal, so whether the session alone authorizes was never "+
					"observed", ep)
			return nil, false
		}

		if controlIncomplete == "" && !sameToolListing(baseline, stripped) {
			controlIncomplete = "the credential-stripped listing at %s did not match the credentialed listing or first page"
		}
		if controlIncomplete != "" {
			unfinished(controlIncomplete, ep)
			if len(partial) == 0 {
				partial = append(partial, incompleteSessionFinding(e.rule, ep,
					"tools/list with the issued session and no credential returned a tool listing",
					fmt.Sprintf(controlIncomplete, ep)))
			}
			return nil, false
		}

		return []attack.Finding{e.finding(ep, anonSession.SessionID)}, true
	})
	findings = append(partial, findings...)
	if incomplete != "" {
		return findings, fmt.Errorf("%w: %s", attack.ErrInconclusive, incomplete)
	}
	if errors.Is(err, attack.ErrInconclusive) && observed.rank > rankNothing {
		return nil, inconclusive(handshakeRefusal{observed.reason})
	}
	return findings, err
}

// credentialFor returns the credential to establish the session with, preferring
// an explicit principal so a multi-principal scan behaves predictably.
func credentialFor(opts attack.Options) string {
	for _, p := range opts.Principals {
		if p.Token != "" {
			return p.Token
		}
	}
	return opts.Token
}

// initialize performs the handshake and returns the session id the server minted,
// which is empty when the server assigns none.
// The response is returned alongside the verdict so a walk that established no
// session can say why. It is nil when nothing answered.
// Implementation metadata is not an access oracle. The subsequent notification
// and tools/list calls establish whether the issued session actually works.
func (e *SessionAsCredentialExecutor) initialize(ctx context.Context, client *attack.HTTPClient,
	endpoint string, headers map[string]string) (session mcpSession, ok bool, resp *attack.Response) {
	resp, err := client.POST(ctx, endpoint, headers, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocolVersion": latestStable,
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"clientInfo":      map[string]interface{}{"name": "batesian", "version": attack.Version},
		},
	})
	if err != nil {
		return mcpSession{}, false, resp
	}
	if classifyAccess(resp, nil, 1) != accessGranted {
		return mcpSession{}, false, resp
	}
	return mcpSession{
		SessionID: resp.Headers.Get("Mcp-Session-Id"), ProtocolVersion: negotiatedVersion(resp.Body),
	}, true, resp
}

func (e *SessionAsCredentialExecutor) initialized(ctx context.Context, client *attack.HTTPClient,
	endpoint string, session mcpSession, credentials map[string]string) bool {
	headers := session.header()
	for name, value := range credentials {
		headers[name] = value
	}
	resp, err := client.POST(ctx, endpoint, headers, map[string]interface{}{
		"jsonrpc": "2.0", "method": "notifications/initialized",
	})
	return initializedNotificationOK(resp, err)
}

type listVerdictMode int

const (
	listSessionOrAuth listVerdictMode = iota
	listAuthOnly
	listAnonymousAuth
)

// toolsList checks for a tool listing or an explicit auth refusal. The no-session
// and never-issued-session controls also accept explicit session refusals.
func (e *SessionAsCredentialExecutor) toolsList(ctx context.Context, client *attack.HTTPClient,
	endpoint string, session mcpSession, headers map[string]string, mode listVerdictMode) (accessVerdict, map[string]interface{}) {
	h := session.header()
	if h == nil {
		h = map[string]string{}
	}
	for k, v := range headers {
		h[k] = v
	}
	resp, err := client.POST(ctx, endpoint, h, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
		"params":  map[string]interface{}{},
	})
	if err != nil || resp == nil {
		return accessUndetermined, nil
	}
	body, _ := parseResponseBody(resp.Body)
	if mode == listAuthOnly || mode == listAnonymousAuth {
		// Anonymous handler refusals may use the SDK's internal-error code.
		if mode == listAnonymousAuth && sessionAuthRefusal(resp) {
			return accessRefused, nil
		}
		if sessionInternalFailure(resp) {
			return accessUndetermined, nil
		}
		if sessionAuthRefusal(resp) {
			return accessRefused, nil
		}
		return requireToolListing(classifyAuthAccess(resp, nil, 2), resp), body
	}
	// These statuses refuse access even when the body reports an internal error.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusNotFound {
		return accessRefused, nil
	}
	if sessionBackendFailure(resp) {
		return accessUndetermined, nil
	}
	if sessionAuthRefusal(resp) || sessionRefusalResponse(resp, 2) || sessionPlainTextRefusal(resp) {
		return accessRefused, nil
	}
	// A matching session refusal on 4xx also takes precedence over an internal error.
	if sessionResponseStatus(resp) && resp.StatusCode >= 400 && matchesRPCID(body, 2) &&
		validRPCError(body) && sessionRefusalMessage(jsonRPCErrorMessage(resp.Body), true) {
		return accessRefused, nil
	}
	// A failed no-session check must stop before replay.
	if session.SessionID == "" {
		code, _ := jsonRPCErrorCode(resp.Body)
		if !sessionResponseStatus(resp) || code == -32603 {
			return accessUndetermined, nil
		}
	}
	// A bare 400 can reject the missing header. An unrelated error cannot.
	if session.SessionID == "" && resp.StatusCode == http.StatusBadRequest &&
		strings.TrimSpace(string(resp.Body)) == "" {
		return accessRefused, nil
	}
	if resp.IsSuccess() && matchesRPCID(body, 2) && validRPCResult(body) && hasToolListing(body) {
		return accessGranted, body
	}
	// An unknown error leaves the control uncertain, but still permits replay.
	if session.SessionID == "" && (resp.StatusCode >= 400 && resp.StatusCode < 500 ||
		matchesRPCID(body, 2) && validRPCError(body)) {
		return accessUnknownError, nil
	}
	return accessUndetermined, nil
}

func (e *SessionAsCredentialExecutor) finding(endpoint, anonSession string) attack.Finding {
	// The anonymous-handshake control reads differently depending on how the server
	// answered it, and both readings are evidence, so state which one happened
	// rather than asserting a refusal that may not have been the one observed.
	anonLine := "initialize with no credential: refused, so the handshake is gated\n"
	if anonSession != "" {
		anonLine = "tools/list with a session issued to an ANONYMOUS handshake " +
			"and no credential: refused\n"
	}
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      "MCP server accepts its session ID as a credential (session used for authentication)",
		Description: fmt.Sprintf(
			"tools/list at %s was answered for a request carrying no credential, on the strength of "+
				"the Mcp-Session-Id the server itself issued. The same request presenting a session id "+
				"the server never issued was refused, and an unauthenticated request with no session at "+
				"all was refused, so authorization is enforced and the session id is what satisfied it. "+
				"The Security Best Practices require that servers implementing authorization verify all "+
				"inbound requests and state that servers MUST NOT use sessions for authentication. A "+
				"session ID exposed in a log or trace could be replayed against this server.", endpoint),
		Evidence: fmt.Sprintf(
			"endpoint: %s\nsession id issued to the credentialed handshake: [redacted]\n"+
				"tools/list with session + credential: answered\n"+
				"%s"+
				"tools/list with no session and no credential: refused\n"+
				"tools/list with a never-issued session id and no credential: refused\n"+
				"tools/list with the issued session id and NO credential: answered\n"+
				"tool inventory comparison: same listing or non-empty first page (names omitted)",
			endpoint, anonLine),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
}
