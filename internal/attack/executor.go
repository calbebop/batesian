// Package attack defines the Executor interface and shared utilities
// for all Batesian attack implementations.
package attack

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
)

// Executor runs a single attack rule against a target and returns findings.
type Executor interface {
	// Execute runs the attack and returns a (possibly empty) list of findings.
	Execute(ctx context.Context, target string, opts Options) ([]Finding, error)
}

// ErrInconclusive marks an incomplete rule. The engine reports it as skipped
// and retains any findings from completed subchecks. Wrap it to add detail.
var ErrInconclusive = errors.New("rule could not reach a testable endpoint")

// RuleContext carries the metadata from a rule that executors need to populate findings.
// This avoids importing the rules package inside executor packages (preventing import cycles).
type RuleContext struct {
	ID          string
	Name        string
	Severity    string
	Remediation string
}

// Options carries per-scan configuration into each executor.
type Options struct {
	// OOBListenerURL is the base URL of the local OOB callback listener.
	// Empty if OOB is not enabled.
	OOBListenerURL string

	// Token is an optional bearer token for authenticated requests.
	Token string

	// TimeoutSeconds is the per-request HTTP timeout.
	TimeoutSeconds int

	// SkipTLS disables TLS certificate verification.
	SkipTLS bool

	// Proxy routes every request through an intercepting proxy, which is how a
	// scan gets reviewed in Burp or ZAP. Empty means consult the environment
	// (HTTPS_PROXY, HTTP_PROXY, NO_PROXY).
	//
	// An intercepting proxy presents its own CA, so this is normally paired with
	// SkipTLS. It is deliberately not implied: quietly dropping certificate
	// verification because a proxy was requested is the kind of surprise this
	// tool should not spring.
	Proxy string

	// A2AGRPCTarget is an explicit, card-matched gRPC endpoint for opt-in A2A checks.
	A2AGRPCTarget string

	// A2ABatchProbe supplies a disposable owner task for a read-only batch check.
	A2ABatchProbe *A2ABatchProbe

	// OAuthOrigins are exact additional origins the operator has authorized for
	// target-advertised OAuth endpoints. The scan target's own origin is always
	// allowed. Everything else is denied unless it appears here.
	OAuthOrigins []string

	// MCPLegacyOAuthDiscovery permits same-origin authorization-server metadata
	// without protected-resource metadata on an explicitly selected target.
	MCPLegacyOAuthDiscovery bool

	// MCPScopeTools are exact tool names the scope-confusion rule may invoke.
	MCPScopeTools []string

	// MCPInvokeTools are exact names the traversal and task rules may call.
	MCPInvokeTools []string

	// MCPSubscriptionProbe permits one configured update of a disposable resource.
	MCPSubscriptionProbe *MCPSubscriptionProbe

	MCPEventsPollProbe *MCPEventsPollProbe

	// MCPMRTRProbe scopes an opt-in read-only elicitation replay.
	MCPMRTRProbe *MCPMRTRProbe

	// MCPFilesystemSuffixProbe scopes the opt-in filesystem boundary check.
	MCPFilesystemSuffixProbe *MCPFilesystemSuffixProbe

	// MCPFilesystemSymlinkProbe scopes a disposable metadata check.
	MCPFilesystemSymlinkProbe *MCPFilesystemSymlinkProbe

	// MCPFetchRobotsProbe scopes an approved Fetch canary check.
	MCPFetchRobotsProbe *MCPFetchRobotsProbe

	// MCPFetchRobotsRedirectProbe scopes an approved redirect canary check.
	MCPFetchRobotsRedirectProbe *MCPFetchRobotsRedirectProbe

	// Verbose enables debug logging.
	Verbose bool

	// AudienceClaim is the operator-supplied expected JWT `aud` value for the
	// target MCP resource server. Currently consumed only by mcp-oauth-audience-002,
	// which derives canary-mismatch probes (substring/case/array-shape) from this
	// value. When empty, that rule attempts RFC 9728 protected-resource-metadata
	// auto-discovery and otherwise reports Inconclusive.
	AudienceClaim string

	// MCPCrossAudienceToken opts into a read-only bearer check with a token
	// issued for another resource. It is not shared with other rules.
	MCPCrossAudienceToken string

	// Principals are additional authenticated identities (each with its own token
	// and optional tenant) that multi-step chained rules can act as. Cross-tenant
	// and handoff rules need at least two principals to prove that one identity
	// cannot reach another's objects. Empty for single-principal scans, where
	// Token is the only identity.
	Principals []Principal

	// ExpectedDenials are explicit authorization boundaries for observed access.
	ExpectedDenials []ExpectedDenial

	// DryRun records a redacted request plan without sending traffic.
	DryRun bool

	// Recorder collects the requests captured during a dry run. It must be non-nil
	// when DryRun is set; the engine stamps the active rule onto it per rule.
	Recorder *Recorder

	// Discovery shares MCP endpoint resolution within a scan. Engine.Run creates
	// a fresh cache per call when nil. A supplied cache is caller-owned and reused.
	// Direct executor calls with nil discovery do not cache.
	Discovery *DiscoveryCache

	// TargetState records objects created on the target during a rule run.
	TargetState *TargetState

	BindingState *BindingState
}

// A2ABatchProbe identifies an owner-readable task and unique text in its content.
type A2ABatchProbe struct {
	TaskID        string
	PrivateMarker string
}

// MCPSubscriptionProbe supplies the resource and update call for an opt-in check.
type MCPSubscriptionProbe struct {
	Owner            string
	Caller           string
	ResourceURI      string
	TriggerTool      string
	TriggerArguments map[string]interface{}
}

type MCPEventsPollProbe struct {
	Owner            string
	Caller           string
	EventName        string
	EventArguments   map[string]interface{}
	TriggerTool      string
	TriggerArguments map[string]interface{}
	PrivateMarker    string
}

type MCPMRTRProbe struct {
	Owner         string
	Caller        string
	ResourceURI   string
	RequestKey    string
	ResponseField string
	ResponseValue string
	ExpectedText  string
}

// MCPFilesystemSuffixProbe names the operator's disposable allowed directory.
type MCPFilesystemSuffixProbe struct {
	AllowedDirectory string
}

type MCPFilesystemSymlinkProbe struct {
	AllowedDirectory string
	LinkName         string
	OutsidePath      string
	OutsideSizeBytes int64
}

// Principal is an authenticated identity a chained rule can act as. Multi-tenant
// isolation and session-handoff rules use two or more principals to attempt
// cross-principal access that must hard-fail.
type Principal struct {
	// Name is a logical label for the identity, e.g. "tenant-a". Used in evidence
	// and ChainStep provenance.
	Name string
	// Token is the bearer token authenticating this principal.
	Token string
	// Tenant is the tenant/org identifier this principal belongs to, when the
	// target models multi-tenancy. May equal Name.
	Tenant string
	// Headers are extra request headers a server uses to route or scope the
	// principal's tenant (e.g. {"X-Tenant-Id": "A"}). Optional.
	Headers map[string]string
}

// Confidence describes how certain the finding is.
// "confirmed" means an observed action crossed an established boundary.
// "indicator" means exploitability is not proven.
type Confidence string

const (
	ConfirmedExploit Confidence = "confirmed"
	RiskIndicator    Confidence = "indicator"
)

// Finding represents a confirmed vulnerability or notable observation.
type Finding struct {
	RuleID   string
	RuleName string
	Severity string
	// Confidence describes whether the finding is a confirmed exploit or a risk indicator.
	// Confirmed findings crossed an intrinsic or operator-declared boundary.
	// Indicator findings require manual verification.
	Confidence  Confidence
	Title       string
	Description string
	Evidence    string
	Remediation string
	TargetURL   string
	// FingerprintKey distinguishes findings from the same rule and target in SARIF.
	FingerprintKey string `json:"-"`
	// Access is internal policy-matching metadata, not part of scan output.
	Access *AccessObservation `json:"-"`
	// Chain is the optional provenance trail for findings produced by a
	// multi-step chained rule. Nil/empty for single-shot rules.
	Chain []ChainStep
	// Related retains findings subsumed during cross-rule coalescing.
	Related []Finding
}

// EffectiveConfidence requires explicit confirmation and nonempty evidence.
func (f Finding) EffectiveConfidence() Confidence {
	if f.Confidence == ConfirmedExploit && strings.TrimSpace(f.Evidence) != "" {
		return ConfirmedExploit
	}
	return RiskIndicator
}

// Vars holds template variable substitutions for a single attack execution.
type Vars struct {
	BaseURL     string
	OOBListener string
	RandID      string
}

// NewVars creates a Vars instance for the given target, pre-populating RandID.
func NewVars(baseURL, oobListener string) Vars {
	return Vars{
		BaseURL:     baseURL,
		OOBListener: oobListener,
		RandID:      randomID(),
	}
}

// Expand replaces {{BaseURL}}, {{OOBListener}}, and {{RandID}} in s.
func (v Vars) Expand(s string) string {
	s = strings.ReplaceAll(s, "{{BaseURL}}", strings.TrimRight(v.BaseURL, "/"))
	s = strings.ReplaceAll(s, "{{OOBListener}}", v.OOBListener)
	s = strings.ReplaceAll(s, "{{RandID}}", v.RandID)
	return s
}

// ExpandMap returns a copy of m with all values expanded.
func (v Vars) ExpandMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, val := range m {
		out[k] = v.Expand(val)
	}
	return out
}

// randomID generates a short random hex string for unique IDs within a run.
func randomID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is extremely unlikely; use a deterministic fallback
		// rather than panicking, as a weak ID is better than aborting a scan.
		return "000000"
	}
	return hex.EncodeToString(b)
}
