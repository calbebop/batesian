// Package config loads and validates Batesian configuration from a batesian.yaml file.
// Values from the file serve as defaults that CLI flags override.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/httpx"
	"gopkg.in/yaml.v3"
)

// defaultFilenames are the config file names searched for in order.
var defaultFilenames = []string{
	"batesian.yaml",
	"batesian.yml",
	".batesian.yaml",
	".batesian.yml",
}

// Config holds the full configuration loaded from a batesian.yaml file.
// All fields are optional; zero values mean "use CLI defaults".
type Config struct {
	// Target is the base URL of the agent or MCP server to scan.
	Target string `yaml:"target"`

	// Protocol filters rules by protocol: "a2a", "mcp", or "" for all.
	Protocol string `yaml:"protocol"`

	// Token is the bearer token used for authenticated requests.
	Token string `yaml:"token"`

	// Output is the output format: "table", "json", "sarif".
	Output string `yaml:"output"`

	// TimeoutSeconds is the per-request HTTP timeout.
	TimeoutSeconds int `yaml:"timeout"`
	// ScanBudgetSeconds limits rule execution; zero disables it.
	ScanBudgetSeconds int `yaml:"scan_budget"`

	// SkipTLS disables TLS certificate verification.
	SkipTLS bool `yaml:"skip_tls"`

	// Proxy routes every request through an intercepting proxy, so a scan can be
	// reviewed in Burp or ZAP. Empty leaves the environment in charge
	// (HTTPS_PROXY, HTTP_PROXY, NO_PROXY).
	Proxy string `yaml:"proxy"`

	// A2AGRPCTarget permits the opt-in A2A gRPC task check at this exact address.
	A2AGRPCTarget string `yaml:"a2a_grpc_target"`

	// A2ABatchProbe names a disposable task for the read-only confirmed batch check.
	A2ABatchProbe *A2ABatchProbeConfig `yaml:"a2a_batch_probe"`

	// OAuthOrigins are exact additional origins that target-advertised OAuth
	// endpoints may use. The target origin itself is always allowed.
	OAuthOrigins []string `yaml:"oauth_origins"`

	MCPLegacyOAuthDiscovery bool `yaml:"mcp_legacy_oauth_discovery"`

	// MCPScopeTools are approved calls the limited principal should be denied.
	MCPScopeTools []string `yaml:"mcp_scope_tools"`

	// MCPInvokeTools are exact names the traversal and task rules may call.
	MCPInvokeTools []string `yaml:"mcp_invoke_tools"`

	// MCPSubscriptionProbe permits one explicit update of a disposable resource.
	MCPSubscriptionProbe *MCPSubscriptionProbeConfig `yaml:"mcp_subscription_probe"`

	// MCPEventsPollProbe permits one event-producing call on a disposable fixture.
	MCPEventsPollProbe *MCPEventsPollProbeConfig `yaml:"mcp_events_poll_probe"`

	// MCPMRTRProbe answers one approved form on a private resource read.
	MCPMRTRProbe *MCPMRTRProbeConfig `yaml:"mcp_mrtr_probe"`

	// MCPFilesystemSuffixProbe tests a disposable filesystem boundary.
	MCPFilesystemSuffixProbe *MCPFilesystemSuffixProbeConfig `yaml:"mcp_filesystem_suffix_probe"`

	// MCPFilesystemSymlinkProbe tests an operator-prepared symlink fixture.
	MCPFilesystemSymlinkProbe *MCPFilesystemSymlinkProbeConfig `yaml:"mcp_filesystem_symlink_probe"`

	// MCPFetchRobotsProbe tests a robots policy on an owned canary origin.
	MCPFetchRobotsProbe *MCPFetchRobotsProbeConfig `yaml:"mcp_fetch_robots_probe"`

	// MCPFetchRobotsRedirectProbe tests robots enforcement after a canary redirect.
	MCPFetchRobotsRedirectProbe *MCPFetchRobotsRedirectProbeConfig `yaml:"mcp_fetch_robots_redirect_probe"`

	// RuleIDs is an explicit list of rule IDs to run.
	RuleIDs []string `yaml:"rule_ids"`

	// Tags filters rules by tag.
	Tags []string `yaml:"tags"`

	// Severities filters rules by severity.
	Severities []string `yaml:"severities"`

	// RulesDir is an additional directory containing custom rule YAML files.
	RulesDir string `yaml:"rules_dir"`

	// OOBURL is the URL of a pre-configured external OOB listener. When empty,
	// the SSRF rule (a2a-push-ssrf-001) starts a local listener automatically.
	OOBURL string `yaml:"oob_url"`

	// AudienceClaim is the expected JWT `aud` value for the target MCP resource
	// server. Used by mcp-oauth-audience-002 to construct canary-mismatch probes.
	// When empty, batesian falls back to RFC 9728 protected-resource-metadata
	// discovery before skipping the rule with Inconclusive.
	AudienceClaim string `yaml:"audience_claim"`

	// MCPCrossAudienceToken is valid for another resource, for the opt-in
	// audience check. An environment reference is recommended.
	MCPCrossAudienceToken string `yaml:"mcp_cross_audience_token"`

	// Principals are additional authenticated identities for multi-tenant and
	// handoff chained rules. Each needs a valid token; cross-tenant isolation
	// rules use two or more to attempt access that must fail.
	Principals []PrincipalConfig `yaml:"principals"`

	// ExpectedDenials are operator-declared access boundaries. They do not
	// change which requests a scan sends.
	ExpectedDenials []ExpectedDenialConfig `yaml:"expected_denials"`
}

// ExpectedDenialConfig names one operation and caller/owner relationship.
type ExpectedDenialConfig struct {
	Operation    string `yaml:"operation"`
	Caller       string `yaml:"caller"`
	CallerTenant string `yaml:"caller_tenant"`
	Owner        string `yaml:"owner"`
	OwnerTenant  string `yaml:"owner_tenant"`
}

// PrincipalConfig is one authenticated identity declared in batesian.yaml.
type PrincipalConfig struct {
	// Name is a logical label for the identity, e.g. "tenant-a".
	Name string `yaml:"name"`
	// Token is the bearer token authenticating this principal.
	Token string `yaml:"token"`
	// Tenant is the tenant/org identifier this principal belongs to.
	Tenant string `yaml:"tenant"`
	// Headers are extra request headers used for tenant routing/scoping.
	Headers map[string]string `yaml:"headers"`
}

// A2ABatchProbeConfig supplies the owner task and a unique private text marker.
type A2ABatchProbeConfig struct {
	TaskID        string `yaml:"task_id"`
	PrivateMarker string `yaml:"private_marker"`
}

// MCPSubscriptionProbeConfig supplies an owner-only update and its resource.
type MCPSubscriptionProbeConfig struct {
	Owner            string                 `yaml:"owner"`
	Caller           string                 `yaml:"caller"`
	ResourceURI      string                 `yaml:"resource_uri"`
	TriggerTool      string                 `yaml:"trigger_tool"`
	TriggerArguments map[string]interface{} `yaml:"trigger_arguments"`
}

type MCPEventsPollProbeConfig struct {
	Owner            string                 `yaml:"owner"`
	Caller           string                 `yaml:"caller"`
	EventName        string                 `yaml:"event_name"`
	EventArguments   map[string]interface{} `yaml:"event_arguments"`
	TriggerTool      string                 `yaml:"trigger_tool"`
	TriggerArguments map[string]interface{} `yaml:"trigger_arguments"`
	PrivateMarker    string                 `yaml:"private_marker"`
}

type MCPMRTRProbeConfig struct {
	Owner         string `yaml:"owner"`
	Caller        string `yaml:"caller"`
	ResourceURI   string `yaml:"resource_uri"`
	RequestKey    string `yaml:"request_key"`
	ResponseField string `yaml:"response_field"`
	ResponseValue string `yaml:"response_value"`
	ExpectedText  string `yaml:"expected_text"`
}

func containsExactString(value interface{}, marker string) bool {
	switch v := value.(type) {
	case string:
		return v == marker
	case map[string]interface{}:
		for _, item := range v {
			if containsExactString(item, marker) {
				return true
			}
		}
	case []interface{}:
		for _, item := range v {
			if containsExactString(item, marker) {
				return true
			}
		}
	}
	return false
}

// MCPFilesystemSuffixProbeConfig names an allowed directory on the target.
type MCPFilesystemSuffixProbeConfig struct {
	AllowedDirectory string `yaml:"allowed_directory"`
}

type MCPFilesystemSymlinkProbeConfig struct {
	AllowedDirectory string `yaml:"allowed_directory"`
	LinkName         string `yaml:"link_name"`
	OutsidePath      string `yaml:"outside_path"`
	OutsideSizeBytes int64  `yaml:"outside_size_bytes"`
}

type MCPFetchRobotsProbeConfig struct {
	Origin        string   `yaml:"origin"`
	PrivatePath   string   `yaml:"private_path"`
	PrivateMarker string   `yaml:"private_marker"`
	Variants      []string `yaml:"variants"`
}

type MCPFetchRobotsRedirectProbeConfig struct {
	Origin        string `yaml:"origin"`
	PrivatePath   string `yaml:"private_path"`
	PrivateMarker string `yaml:"private_marker"`
	RedirectPath  string `yaml:"redirect_path"`
}

// Load reads path or discovers a config in the current directory and its parents.
func Load(path string) (*Config, error) {
	cfg, _, err := LoadWithSource(path)
	return cfg, err
}

// LoadWithSource also returns the absolute path of the loaded file.
// A missing discovered config returns defaults and an empty path.
func LoadWithSource(path string) (*Config, string, error) {
	if path == "" {
		var err error
		path, err = findConfigFile()
		if err != nil {
			return nil, "", err
		}
		if path == "" {
			return &Config{}, "", nil
		}
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, "", fmt.Errorf("resolving config file %s: %w", path, err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("reading config file %s: %w", path, err)
	}

	var cfg Config
	if err := decodeConfig(data, &cfg); err != nil {
		return nil, "", fmt.Errorf("parsing config file %s: %w", path, err)
	}

	if err := cfg.validate(path); err != nil {
		return nil, "", err
	}

	return &cfg, path, nil
}

func decodeConfig(data []byte, cfg *Config) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}

	var extra yaml.Node
	if err := decoder.Decode(&extra); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return errors.New("multiple YAML documents are not supported")
}

// validate checks that enum fields contain only recognized values.
func (c *Config) validate(path string) error {
	if c.TimeoutSeconds != 0 {
		if _, err := httpx.TimeoutDuration(c.TimeoutSeconds); err != nil {
			return fmt.Errorf("config %s: invalid timeout: %w", path, err)
		}
	}
	if c.ScanBudgetSeconds != 0 {
		if _, err := httpx.TimeoutDuration(c.ScanBudgetSeconds); err != nil {
			return fmt.Errorf("config %s: invalid scan_budget: %w", path, err)
		}
	}
	if c.A2AGRPCTarget != "" {
		if strings.TrimSpace(c.Target) == "" {
			return fmt.Errorf("config %s: a2a_grpc_target requires a target in the same config file", path)
		}
		if _, err := attack.ParseA2AGRPCTarget(c.A2AGRPCTarget); err != nil {
			return fmt.Errorf("config %s: invalid a2a_grpc_target: %w", path, err)
		}
	}
	if probe := c.A2ABatchProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" {
			return fmt.Errorf("config %s: a2a_batch_probe requires a target in the same config file", path)
		}
		if probe.TaskID == "" || strings.TrimSpace(probe.TaskID) != probe.TaskID ||
			len(probe.TaskID) > 256 || strings.ContainsAny(probe.TaskID, "\r\n\t") {
			return fmt.Errorf("config %s: a2a_batch_probe requires a task_id of at most 256 bytes", path)
		}
		if len(probe.PrivateMarker) < 16 || len(probe.PrivateMarker) > 256 ||
			strings.TrimSpace(probe.PrivateMarker) != probe.PrivateMarker ||
			strings.ContainsAny(probe.PrivateMarker, "\r\n") {
			return fmt.Errorf("config %s: a2a_batch_probe requires a unique private_marker of 16 to 256 bytes", path)
		}
	}

	validProtocols := map[string]bool{"": true, "a2a": true, "mcp": true}
	if !validProtocols[c.Protocol] {
		return fmt.Errorf("config %s: invalid protocol %q; must be \"a2a\", \"mcp\", or omit for all", path, c.Protocol)
	}

	validOutputs := map[string]bool{"": true, "table": true, "json": true, "sarif": true}
	if !validOutputs[c.Output] {
		return fmt.Errorf("config %s: invalid output %q; must be table, json, or sarif", path, c.Output)
	}

	validSeverities := map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
	for _, s := range c.Severities {
		if !validSeverities[s] {
			return fmt.Errorf("config %s: invalid severity %q; must be critical, high, medium, low, or info", path, s)
		}
	}

	seen := map[string]bool{}
	for i, p := range c.Principals {
		if p.Name == "" {
			return fmt.Errorf("config %s: principals[%d] is missing a name", path, i)
		}
		if seen[p.Name] {
			return fmt.Errorf("config %s: duplicate principal name %q", path, p.Name)
		}
		seen[p.Name] = true
	}
	if c.MCPCrossAudienceToken != "" {
		if strings.TrimSpace(c.Target) == "" {
			return fmt.Errorf("config %s: mcp_cross_audience_token requires a target in the same config file", path)
		}
	}
	if probe := c.MCPSubscriptionProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" {
			return fmt.Errorf("config %s: mcp_subscription_probe requires a target in the same config file", path)
		}
		if probe.Owner == probe.Caller || !seen[probe.Owner] || !seen[probe.Caller] {
			return fmt.Errorf("config %s: mcp_subscription_probe requires distinct configured owner and caller principals", path)
		}
		uri, err := url.Parse(probe.ResourceURI)
		if probe.ResourceURI == "" || strings.TrimSpace(probe.ResourceURI) != probe.ResourceURI ||
			err != nil || uri.Scheme == "" {
			return fmt.Errorf("config %s: mcp_subscription_probe requires an absolute resource_uri", path)
		}
		if probe.TriggerTool == "" || strings.TrimSpace(probe.TriggerTool) != probe.TriggerTool ||
			probe.TriggerArguments == nil {
			return fmt.Errorf("config %s: mcp_subscription_probe requires trigger_tool and trigger_arguments", path)
		}
		args, err := json.Marshal(probe.TriggerArguments)
		if err != nil || len(args) > 16<<10 {
			return fmt.Errorf("config %s: mcp_subscription_probe trigger_arguments must be JSON-compatible and at most 16 KiB", path)
		}
	}
	if probe := c.MCPEventsPollProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" || probe.Owner == probe.Caller ||
			!seen[probe.Owner] || !seen[probe.Caller] {
			return fmt.Errorf("config %s: mcp_events_poll_probe requires a target and distinct configured principals", path)
		}
		if probe.EventName == "" || strings.TrimSpace(probe.EventName) != probe.EventName ||
			probe.TriggerTool == "" || strings.TrimSpace(probe.TriggerTool) != probe.TriggerTool ||
			probe.EventArguments == nil || probe.TriggerArguments == nil ||
			len(probe.PrivateMarker) < 16 || len(probe.PrivateMarker) > 128 ||
			strings.TrimSpace(probe.PrivateMarker) != probe.PrivateMarker {
			return fmt.Errorf("config %s: mcp_events_poll_probe requires an event, trigger, arguments, and 16-128 character private_marker", path)
		}
		eventArgs, eventErr := json.Marshal(probe.EventArguments)
		triggerArgs, triggerErr := json.Marshal(probe.TriggerArguments)
		if eventErr != nil || triggerErr != nil || len(eventArgs) > 16<<10 || len(triggerArgs) > 16<<10 ||
			containsExactString(probe.EventArguments, probe.PrivateMarker) ||
			!containsExactString(probe.TriggerArguments, probe.PrivateMarker) {
			return fmt.Errorf("config %s: mcp_events_poll_probe arguments must be JSON-compatible and the trigger must contain the exact marker", path)
		}
	}
	if probe := c.MCPMRTRProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" || probe.Owner == probe.Caller ||
			!seen[probe.Owner] || !seen[probe.Caller] {
			return fmt.Errorf("config %s: mcp_mrtr_probe requires a target and distinct configured principals", path)
		}
		uri, err := url.Parse(probe.ResourceURI)
		if err != nil || uri.Scheme == "" || strings.TrimSpace(probe.ResourceURI) != probe.ResourceURI {
			return fmt.Errorf("config %s: mcp_mrtr_probe requires an absolute resource_uri", path)
		}
		if probe.RequestKey == "" || probe.ResponseField == "" ||
			len(probe.RequestKey) > 128 || len(probe.ResponseField) > 128 ||
			strings.TrimSpace(probe.RequestKey) != probe.RequestKey ||
			strings.TrimSpace(probe.ResponseField) != probe.ResponseField {
			return fmt.Errorf("config %s: mcp_mrtr_probe requires bounded request_key and response_field", path)
		}
		if len(probe.ResponseValue) < 16 || len(probe.ResponseValue) > 256 ||
			len(probe.ExpectedText) < 16 || len(probe.ExpectedText) > 256 ||
			probe.ResponseValue == probe.ExpectedText ||
			strings.TrimSpace(probe.ResponseValue) != probe.ResponseValue ||
			strings.TrimSpace(probe.ExpectedText) != probe.ExpectedText {
			return fmt.Errorf("config %s: mcp_mrtr_probe requires distinct 16-256 byte response_value and expected_text", path)
		}
	}
	if probe := c.MCPFilesystemSuffixProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" {
			return fmt.Errorf("config %s: mcp_filesystem_suffix_probe requires a target in the same config file", path)
		}
		root := probe.AllowedDirectory
		if !strings.HasPrefix(root, "/") || root == "/" || pathpkg.Clean(root) != root ||
			strings.TrimSpace(root) != root || strings.ContainsAny(root, "'\"\\\r\n\t") {
			return fmt.Errorf("config %s: mcp_filesystem_suffix_probe requires a canonical, non-root POSIX allowed_directory without quotes", path)
		}
	}
	if probe := c.MCPFilesystemSymlinkProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" {
			return fmt.Errorf("config %s: mcp_filesystem_symlink_probe requires a target in the same config file", path)
		}
		root, outside := probe.AllowedDirectory, probe.OutsidePath
		validPath := func(p string) bool {
			return strings.HasPrefix(p, "/") && p != "/" && pathpkg.Clean(p) == p &&
				strings.TrimSpace(p) == p && !strings.ContainsAny(p, "'\"\\\r\n\t")
		}
		if !validPath(root) || !validPath(outside) || outside == root || strings.HasPrefix(outside, root+"/") {
			return fmt.Errorf("config %s: mcp_filesystem_symlink_probe requires canonical POSIX paths with outside_path outside allowed_directory", path)
		}
		name := probe.LinkName
		if name == "" || name == "." || name == ".." || len(name) > 128 ||
			strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
			return fmt.Errorf("config %s: mcp_filesystem_symlink_probe requires a simple link_name", path)
		}
		if probe.OutsideSizeBytes < 1024 || probe.OutsideSizeBytes > 65536 || probe.OutsideSizeBytes%512 != 0 {
			return fmt.Errorf("config %s: mcp_filesystem_symlink_probe outside_size_bytes must be 1024..65536 and a multiple of 512", path)
		}
	}
	if probe := c.MCPFetchRobotsProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" || !attack.ValidMCPFetchRobotsProbe(&attack.MCPFetchRobotsProbe{
			Origin: probe.Origin, PrivatePath: probe.PrivatePath, PrivateMarker: probe.PrivateMarker,
			Variants: probe.Variants,
		}) {
			return fmt.Errorf("config %s: mcp_fetch_robots_probe requires a target, an HTTPS or loopback HTTP origin without a path, a /batesian-* canary path, a 16..128 character marker, and unique supported variants", path)
		}
	}
	if probe := c.MCPFetchRobotsRedirectProbe; probe != nil {
		if strings.TrimSpace(c.Target) == "" || !attack.ValidMCPFetchRobotsRedirectProbe(&attack.MCPFetchRobotsRedirectProbe{
			Origin: probe.Origin, PrivatePath: probe.PrivatePath,
			PrivateMarker: probe.PrivateMarker, RedirectPath: probe.RedirectPath,
		}) {
			return fmt.Errorf("config %s: mcp_fetch_robots_redirect_probe requires a target, an HTTPS or loopback HTTP origin without a path, a /batesian-* private path and marker, and a distinct /batesian-* redirect path outside the disallow", path)
		}
	}
	seenDenials := map[ExpectedDenialConfig]bool{}
	if len(c.ExpectedDenials) > 0 && strings.TrimSpace(c.Target) == "" {
		return fmt.Errorf("config %s: expected_denials requires a target in the same config file", path)
	}
	for i, denial := range c.ExpectedDenials {
		if err := validateExpectedDenial(denial); err != nil {
			return fmt.Errorf("config %s: expected_denials[%d]: %w", path, i, err)
		}
		if seenDenials[denial] {
			return fmt.Errorf("config %s: duplicate expected_denials[%d]", path, i)
		}
		seenDenials[denial] = true
	}

	return nil
}

func validateExpectedDenial(d ExpectedDenialConfig) error {
	for name, value := range map[string]string{
		"operation": d.Operation, "caller": d.Caller, "caller_tenant": d.CallerTenant,
		"owner": d.Owner, "owner_tenant": d.OwnerTenant,
	} {
		if value != strings.TrimSpace(value) {
			return fmt.Errorf("%s must not have surrounding whitespace", name)
		}
	}
	switch d.Operation {
	case attack.MCPPromptsList, attack.MCPPromptsGet, attack.MCPCompletionComplete:
		if d.Caller != "anonymous" || d.Owner != "" || d.CallerTenant != "" || d.OwnerTenant != "" {
			return errors.New("MCP access policy requires caller: anonymous and no owner or tenant")
		}
	case attack.MCPTasksGet, attack.MCPTasksUpdate, attack.MCPTasksCancel, attack.MCPResourcesRead, attack.MCPSessionUse:
		if d.Caller == "" || d.Owner == "" || d.Caller == d.Owner || d.Caller == "anonymous" ||
			d.Caller == "default" || d.Owner == "anonymous" || d.Owner == "default" {
			return errors.New("MCP cross-principal policy requires distinct named caller and owner principals")
		}
	case attack.A2ATasksGet:
		if d.Caller != "anonymous" || d.Owner != "default" || d.CallerTenant != "" || d.OwnerTenant != "" {
			return errors.New("A2A task-read policy requires caller: anonymous, owner: default, and no tenant")
		}
	case attack.A2ATasksList:
		if d.Caller == "anonymous" && d.Owner == "default" && d.CallerTenant == "" && d.OwnerTenant == "" {
			break
		}
		if d.Caller == "" || d.Owner == "" || d.Caller == d.Owner ||
			d.Caller == "anonymous" || d.Caller == "default" || d.Owner == "anonymous" || d.Owner == "default" {
			return errors.New("A2A cross-principal task-list policy requires distinct named caller and owner principals")
		}
	case attack.A2ATasksCancel:
		if d.Caller == "" || d.Owner == "" || d.Caller == d.Owner ||
			(d.Caller == "anonymous" && d.CallerTenant != "") {
			return errors.New("A2A task-cancel policy requires distinct caller and owner names")
		}
	case attack.A2APushConfigsWrite, attack.A2APushConfigsRead,
		attack.A2APushConfigsList, attack.A2APushConfigsDelete:
		if d.Caller == "" || d.Owner == "" || d.Caller == d.Owner ||
			d.Caller == "default" || d.Owner == "anonymous" || d.Owner == "default" ||
			(d.Caller == "anonymous" && (d.Operation != attack.A2APushConfigsWrite || d.CallerTenant != "")) {
			return errors.New("A2A push-config policy requires distinct named caller and owner principals (anonymous is allowed only for writes)")
		}
	default:
		return fmt.Errorf("unsupported operation %q", d.Operation)
	}
	return nil
}

// findConfigFile searches cwd and parent directories for a config file.
func findConfigFile() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}

	for {
		for _, name := range defaultFilenames {
			candidate := filepath.Join(dir, name)
			if _, err := os.Stat(candidate); err == nil {
				return candidate, nil
			} else if !os.IsNotExist(err) {
				return "", fmt.Errorf("checking config file %s: %w", candidate, err)
			}
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}

	return "", nil
}

// Example writes an annotated example batesian.yaml to the given path.
func Example() string {
	return `# batesian.yaml -- Batesian configuration file
# All fields are optional. CLI flags override values set here.
# Place this file in your project root or any parent directory.

# Target agent or MCP server URL.
# target: https://agent.example.com

# Protocol filter: "a2a", "mcp", or omit for all protocols.
# protocol: mcp

# Bearer token for authenticated A2A/MCP endpoints.
# Prefer environment variable BATESIAN_TOKEN over committing secrets here.
# token: ""

# Output format: table (default), json, sarif
# output: sarif

# Per-request HTTP timeout in seconds (default: 10).
# timeout: 30

# Overall rule execution budget in seconds; 0 disables it (default).
# scan_budget: 300

# Disable TLS certificate verification (not recommended for production).
# skip_tls: false

# Route every request through an intercepting proxy, so a whole scan can be
# reviewed in Burp or ZAP. A bare host:port is fine. Usually paired with skip_tls,
# since such proxies present their own CA. Omit to honour HTTPS_PROXY/HTTP_PROXY/
# NO_PROXY instead; note that Go does not send loopback targets through an
# environment proxy, so a scan against 127.0.0.1 needs this set explicitly.
# proxy: 127.0.0.1:8080

# Opt-in A2A v1.0 gRPC task-access check. Must match an unscoped Agent Card
# interface and be paired with two principals below. Plaintext is loopback-only.
# The prototype does not support the explicit proxy setting above.
# a2a_grpc_target: grpcs://agent.example.com:50051

# Read-only batch authorization check against a disposable owner task. Create
# the task first with a unique private text marker. Supply its owner token via
# --token or BATESIAN_TOKEN. This config is bound to target above.
# a2a_batch_probe:
#   task_id: disposable-task-id
#   private_marker: "${A2A_PRIVATE_MARKER}"

# Exact additional origins allowed for target-advertised OAuth endpoints.
# The target origin is always allowed. Add external authorization servers only
# when they are part of the scan scope.
# oauth_origins:
#   - https://login.example.com

# Use same-origin authorization-server discovery without protected-resource
# metadata only for a known legacy MCP deployment.
# mcp_legacy_oauth_discovery: false

# Tools the scope-confusion rule may invoke under all three test identities.
# mcp_scope_tools:
#   - delete_item

# Exact tools the traversal and task rules may call. Review each tool before
# approval; readOnlyHint is supplied by the server and is not a safety guarantee.
# mcp_invoke_tools:
#   - read_file

# Opt-in subscription check against a disposable resource. The owner invokes
# trigger_tool once with these exact arguments. Set target above to lock scope.
# mcp_subscription_probe:
#   owner: tenant-a
#   caller: tenant-b
#   resource_uri: resource://test/disposable
#   trigger_tool: update_test_resource
#   trigger_arguments:
#     value: changed-by-batesian

# Opt-in Events poll check. Use a disposable event and a unique marker in the
# trigger arguments. The owner calls trigger_tool once; no cleanup is performed.
# mcp_events_poll_probe:
#   owner: tenant-a
#   caller: tenant-b
#   event_name: private.item.changed
#   event_arguments: {}
#   trigger_tool: update_test_item
#   trigger_arguments:
#     value: batesian-private-0001
#   private_marker: batesian-private-0001

# Opt-in read-only MRTR form replay. Prepare an owner-only resource whose exact
# text is expected_text. Use a disposable response_value for its one form field.
# mcp_mrtr_probe:
#   owner: tenant-a
#   caller: tenant-b
#   resource_uri: resource://test/private
#   request_key: confirm
#   response_field: answer
#   response_value: batesian-form-answer-0001
#   expected_text: batesian-owner-text-0001

# Opt-in filesystem boundary probe. Use a disposable POSIX directory and
# approve get_file_info with mcp_invoke_tools above. No file contents are read.
# mcp_filesystem_suffix_probe:
#   allowed_directory: /srv/batesian-disposable

# Opt-in symlink metadata check. Prepare the link and outside file yourself.
# Approve get_file_info and list_directory_with_sizes with mcp_invoke_tools.
# mcp_filesystem_symlink_probe:
#   allowed_directory: /srv/batesian-disposable
#   link_name: outside-link
#   outside_path: /srv/batesian-outside/fixture.bin
#   outside_size_bytes: 1536

# Run only these specific rule IDs (comma-separated in CLI, list here).
# rule_ids:
#   - a2a-push-ssrf-001
#   - mcp-oauth-audience-002

# Filter rules by tag.
# tags:
#   - injection
#   - auth

# Filter rules by minimum severity.
# severities:
#   - critical
#   - high

# Additional directory containing custom YAML rule files.
# rules_dir: ./custom-rules

# External OOB listener URL for SSRF detection (a2a-push-ssrf-001).
# When unset, batesian starts a local listener automatically.
# oob_url: https://your-collaborator.net/token

# Expected JWT 'aud' value for the target MCP resource server.
# Consumed by mcp-oauth-audience-002 to derive canary-mismatch probes
# (substring trap, case-canonicalization trap, array-shape trap).
# When unset, batesian attempts RFC 9728 protected-resource-metadata
# discovery; if that also fails, the rule reports Inconclusive.
# audience_claim: https://api.example.com/mcp

# Opt-in valid-token audience check. Set target above and provide a working
# target token via --token or BATESIAN_TOKEN. Use a token issued by the same
# issuer for a different resource; only the audience rule uses this value.
# mcp_cross_audience_token: "${OTHER_RESOURCE_TOKEN}"

# Additional authenticated identities for multi-tenant / handoff rules.
# Cross-tenant isolation checks use two or more principals to confirm that
# one identity's valid token cannot read another tenant's objects.
# Each principal needs a unique name; supply a token and/or tenant-routing
# headers as the target requires.
# Set the named environment variables before scanning; empty values are rejected.
# principals:
#   - name: tenant-a
#     token: "${BATESIAN_TOKEN_A}"
#     tenant: A
#   - name: tenant-b
#     token: "${BATESIAN_TOKEN_B}"
#     tenant: B
#     headers:
#       X-Tenant-Id: B

# Optional expected denials for observed access. Without these, public access
# findings remain indicators. Names must match configured or CLI principals.
# For A2A task reads, owner: default refers to --token.
# For private gRPC task lists, name both configured principals.
# Set target above; a different --target cannot reuse this policy.
# expected_denials:
#   - operation: a2a.tasks.cancel
#     caller: tenant-b
#     caller_tenant: B
#     owner: tenant-a
#     owner_tenant: A
#   - operation: a2a.push_configs.write
#     caller: tenant-b
#     owner: tenant-a
#   - operation: mcp.prompts.get
#     caller: anonymous
#   - operation: mcp.tasks.get
#     caller: tenant-b
#     owner: tenant-a
#   - operation: mcp.resources.read
#     caller: tenant-b
#     owner: tenant-a
#   - operation: mcp.sessions.use
#     caller: tenant-b
#     owner: tenant-a
`
}
