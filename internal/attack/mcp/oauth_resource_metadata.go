package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// OAuthResourceMetadataExecutor checks discovery on a proven OAuth-gated MCP endpoint.
type OAuthResourceMetadataExecutor struct{ rule attack.RuleContext }

func init() {
	attack.Register("mcp-oauth-resource-metadata", func(rc attack.RuleContext) attack.Executor {
		return NewOAuthResourceMetadataExecutor(rc)
	})
}

func NewOAuthResourceMetadataExecutor(rc attack.RuleContext) *OAuthResourceMetadataExecutor {
	return &OAuthResourceMetadataExecutor{rule: rc}
}

type resourceMetadataGate struct {
	endpoint  string
	response  *attack.Response
	method    string
	version   string
	verified  bool
	ambiguous bool
}

func (e *OAuthResourceMetadataExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewHTTPClient(opts, vars)
	anon := attack.NewUnauthHTTPClient(opts, vars)
	gate := probeResourceMetadataGate(ctx, client, anon, vars.BaseURL)
	if !gate.verified {
		if gate.ambiguous {
			return nil, fmt.Errorf("%w: an MCP OAuth gate could not be verified with a valid MCP response and an anonymous Bearer challenge", attack.ErrInconclusive)
		}
		return nil, oauthNotApplicable(ctx, client, vars.BaseURL)
	}
	metaURL := bearerResourceMetadataURL(gate.response.Headers)
	if metaURL != "" {
		if !sameOrigin(gate.endpoint, metaURL) {
			return nil, fmt.Errorf("%w: the protected-resource metadata URL is outside the MCP endpoint's origin", attack.ErrInconclusive)
		}
		verdict, reason := checkResourceMetadata(ctx, anon, metaURL, gate.endpoint)
		switch verdict {
		case metadataValid:
			return nil, nil
		case metadataUnknown:
			return nil, fmt.Errorf("%w: advertised protected-resource metadata could not be judged: %s", attack.ErrInconclusive, reason)
		default:
			return []attack.Finding{e.finding(gate, metaURL, reason)}, nil
		}
	}
	locations, ok := resourceMetadataWellKnown(gate.endpoint)
	if !ok {
		return nil, attack.ErrInconclusive
	}
	var defect string
	unknown := false
	for _, location := range locations {
		verdict, reason := checkResourceMetadata(ctx, anon, location.url, location.resource)
		switch verdict {
		case metadataValid:
			return nil, nil
		case metadataInvalid:
			if defect == "" {
				defect = reason
			}
		case metadataUnknown:
			unknown = true
		}
	}
	if unknown {
		return nil, fmt.Errorf("%w: protected-resource metadata discovery was incomplete", attack.ErrInconclusive)
	}
	if defect == "" {
		defect = "neither the path-specific nor root well-known URI serves metadata"
	}
	return []attack.Finding{e.finding(gate, locations[0].url, defect)}, nil
}

func bearerResourceMetadataURL(headers http.Header) string {
	for _, challenge := range authChallenges(headers) {
		if !strings.EqualFold(challenge.scheme, "Bearer") || challenge.resourceMetadata == "" {
			continue
		}
		parsed, err := url.Parse(challenge.resourceMetadata)
		if err == nil && parsed.IsAbs() {
			return parsed.String()
		}
	}
	return ""
}

func probeResourceMetadataGate(ctx context.Context, client, anon *attack.HTTPClient, baseURL string) resourceMetadataGate {
	var ambiguous bool
	for _, ep := range endpointCandidates(baseURL) {
		legacy, legacyErr := client.POST(ctx, ep, nil, json.RawMessage(mcpInitBody))
		legacyOK := legacyErr == nil && legacy != nil && isMCPInitialize(legacy)
		if legacyOK {
			closeProbeSession(ctx, client, ep, legacy, "", modernVersion)
		}
		legacyAnon, anonErr := anon.POST(ctx, ep, nil, json.RawMessage(mcpInitBody))
		if anonErr == nil && legacyAnon != nil && legacyAnon.StatusCode == http.StatusUnauthorized {
			if legacyOK && hasBearerChallenge(legacyAnon) {
				return resourceMetadataGate{endpoint: ep, response: legacyAnon, method: "initialize",
					version: negotiatedVersion(legacy.Body), verified: true}
			}
			ambiguous = true
		}

		modern := mcpSession{Endpoint: ep, Era: EraModern}
		modernResp, modernErr := modern.post(ctx, client, 1, "server/discover", nil)
		modernOK := modernErr == nil && modernResp != nil &&
			classifyAccess(modernResp, modernErr, 1) == accessGranted && modernAuthResult(modernResp.Body, "server/discover")
		modernAnon, modernAnonErr := modern.post(ctx, anon, 2, "server/discover", nil)
		if modernAnonErr == nil && modernAnon != nil && modernAnon.StatusCode == http.StatusUnauthorized {
			if modernOK && hasBearerChallenge(modernAnon) {
				return resourceMetadataGate{endpoint: ep, response: modernAnon, method: "server/discover", verified: true}
			}
			ambiguous = true
		}
		publicDiscover := modernAnonErr == nil && modernAnon != nil &&
			classifyAccess(modernAnon, modernAnonErr, 2) == accessGranted &&
			modernAuthResult(modernAnon.Body, "server/discover")
		if publicDiscover {
			for _, method := range modernAuthMethods {
				methodResp, methodErr := modern.post(ctx, anon, 3, method, nil)
				if methodErr == nil && methodResp != nil && methodResp.StatusCode == http.StatusUnauthorized {
					if hasBearerChallenge(methodResp) {
						return resourceMetadataGate{endpoint: ep, response: methodResp, method: method, verified: true}
					}
					ambiguous = true
				}
			}
		}
		if legacyOK || modernOK || publicDiscover {
			return resourceMetadataGate{ambiguous: ambiguous}
		}
	}
	return resourceMetadataGate{ambiguous: ambiguous}
}

type resourceMetadataLocation struct {
	url      string
	resource string
}

func resourceMetadataWellKnown(endpoint string) ([]resourceMetadataLocation, bool) {
	u, err := url.Parse(endpoint)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, false
	}
	origin := u.Scheme + "://" + u.Host
	root := resourceMetadataLocation{url: origin + "/.well-known/oauth-protected-resource", resource: origin}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		if u.RawQuery != "" {
			root.url += "?" + u.RawQuery
			root.resource += "?" + u.RawQuery
		}
		return []resourceMetadataLocation{root}, true
	}
	specific := resourceMetadataLocation{
		url:      root.url + path,
		resource: origin + path,
	}
	if u.RawQuery != "" {
		specific.url += "?" + u.RawQuery
		specific.resource += "?" + u.RawQuery
	}
	return []resourceMetadataLocation{specific, root}, true
}

type resourceMetadataVerdict int

const (
	metadataUnknown resourceMetadataVerdict = iota
	metadataValid
	metadataMissing
	metadataInvalid
)

func checkResourceMetadata(ctx context.Context, client *attack.HTTPClient, metadataURL, expectedResource string) (resourceMetadataVerdict, string) {
	resp, err := client.GETOAuthUnauth(ctx, metadataURL)
	if err != nil || resp == nil {
		return metadataUnknown, "metadata request failed"
	}
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		return metadataMissing, "metadata endpoint returned HTTP 404 or 410"
	case http.StatusUnauthorized, http.StatusForbidden:
		return metadataInvalid, "metadata is not publicly readable"
	case http.StatusOK:
	default:
		return metadataUnknown, fmt.Sprintf("metadata returned HTTP %d", resp.StatusCode)
	}
	mediaType, _, mediaErr := mime.ParseMediaType(resp.Headers.Get("Content-Type"))
	if mediaErr != nil || !strings.EqualFold(mediaType, "application/json") || !resp.IsJSON() {
		return metadataInvalid, "metadata is not an application/json object"
	}
	var document struct {
		Resource             json.RawMessage `json:"resource"`
		AuthorizationServers json.RawMessage `json:"authorization_servers"`
	}
	if json.Unmarshal(resp.Body, &document) != nil {
		return metadataInvalid, "metadata JSON is malformed"
	}
	var resource string
	if json.Unmarshal(document.Resource, &resource) != nil || resource != expectedResource {
		return metadataInvalid, "resource does not exactly match the selected metadata location"
	}
	var issuers []string
	if json.Unmarshal(document.AuthorizationServers, &issuers) != nil || len(issuers) == 0 {
		return metadataInvalid, "authorization_servers is missing or empty"
	}
	for _, issuer := range issuers {
		if !validAuthorizationServerIssuer(issuer) {
			return metadataInvalid, "authorization_servers contains an invalid issuer URL"
		}
	}
	return metadataValid, ""
}

func validAuthorizationServerIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(issuer, "#") ||
		strings.TrimSpace(issuer) != issuer {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") || ip != nil && ip.IsLoopback()
}

func (e *OAuthResourceMetadataExecutor) finding(gate resourceMetadataGate, metadataURL, reason string) attack.Finding {
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "medium",
		Confidence: attack.RiskIndicator,
		Title:      "MCP OAuth protected resource metadata is unavailable or invalid",
		Description: fmt.Sprintf("The MCP endpoint at %s returned an OAuth Bearer challenge for %s, but clients could not validate its protected resource metadata: %s.",
			attack.RedactURL(gate.endpoint), gate.method, reason),
		Evidence: fmt.Sprintf("MCP endpoint: %s\nOAuth gate: validated MCP response and anonymous HTTP 401 Bearer challenge\nMetadata URL: %s\nMetadata check: %s\nNo credentials or metadata contents recorded",
			attack.RedactURL(gate.endpoint), attack.RedactURL(metadataURL), reason),
		Remediation: e.rule.Remediation,
		TargetURL:   attack.RedactURL(gate.endpoint),
	}
}
