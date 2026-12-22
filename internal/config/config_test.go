package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/config"
)

func TestLoad_EmptyPath_NoFile(t *testing.T) {
	tmp := t.TempDir()
	chdir(t, tmp)

	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Target != "" {
		t.Errorf("expected empty target, got %q", cfg.Target)
	}
	_, source, err := config.LoadWithSource("")
	if err != nil || source != "" {
		t.Fatalf("missing config source = %q, error = %v", source, err)
	}
}

func TestLoadScanBudget(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    int
		invalid bool
	}{
		{"0", 0, false}, {"30", 30, false}, {"-1", 0, true}, {"9223372037", 0, true},
	} {
		path := filepath.Join(t.TempDir(), "batesian.yaml")
		if err := os.WriteFile(path, []byte("scan_budget: "+tc.value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if tc.invalid {
			if err == nil || !strings.Contains(err.Error(), "scan_budget") {
				t.Errorf("scan_budget %s: error = %v", tc.value, err)
			}
		} else if err != nil || cfg.ScanBudgetSeconds != tc.want {
			t.Errorf("scan_budget %s: config = %+v, error = %v", tc.value, cfg, err)
		}
	}
}

func TestLoadExpectedDenials(t *testing.T) {
	tests := []struct {
		name      string
		yaml      string
		wantError string
	}{
		{"MCP anonymous operation", "expected_denials:\n  - operation: mcp.prompts.get\n    caller: anonymous\n", ""},
		{"A2A tenant relationship", "expected_denials:\n  - operation: a2a.tasks.cancel\n    caller: tenant-b\n    caller_tenant: B\n    owner: tenant-a\n    owner_tenant: A\n", ""},
		{"A2A private task list", "expected_denials:\n  - operation: a2a.tasks.list\n    caller: tenant-b\n    caller_tenant: B\n    owner: tenant-a\n    owner_tenant: A\n", ""},
		{"A2A anonymous task list", "expected_denials:\n  - operation: a2a.tasks.list\n    caller: anonymous\n    owner: default\n", ""},
		{"A2A anonymous push write", "expected_denials:\n  - operation: a2a.push_configs.write\n    caller: anonymous\n    owner: tenant-a\n", ""},
		{"A2A cross push write", "expected_denials:\n  - operation: a2a.push_configs.write\n    caller: tenant-b\n    owner: tenant-a\n", ""},
		{"A2A cross push read", "expected_denials:\n  - operation: a2a.push_configs.read\n    caller: tenant-b\n    owner: tenant-a\n", ""},
		{"A2A cross push list", "expected_denials:\n  - operation: a2a.push_configs.list\n    caller: tenant-b\n    owner: tenant-a\n", ""},
		{"A2A cross push delete", "expected_denials:\n  - operation: a2a.push_configs.delete\n    caller: tenant-b\n    owner: tenant-a\n", ""},
		{"A2A push read rejects anonymous", "expected_denials:\n  - operation: a2a.push_configs.read\n    caller: anonymous\n    owner: tenant-a\n", "anonymous is allowed only for writes"},
		{"A2A push write rejects anonymous tenant", "expected_denials:\n  - operation: a2a.push_configs.write\n    caller: anonymous\n    caller_tenant: B\n    owner: tenant-a\n", "anonymous is allowed only for writes"},
		{"A2A push rejects same principal", "expected_denials:\n  - operation: a2a.push_configs.list\n    caller: tenant-a\n    owner: tenant-a\n", "distinct named caller and owner"},
		{"A2A push rejects default owner", "expected_denials:\n  - operation: a2a.push_configs.delete\n    caller: tenant-b\n    owner: default\n", "distinct named caller and owner"},
		{"A2A task list needs distinct principals", "expected_denials:\n  - operation: a2a.tasks.list\n    caller: tenant-a\n    owner: tenant-a\n", "distinct named caller and owner"},
		{"MCP task relationship", "expected_denials:\n  - operation: mcp.tasks.update\n    caller: tenant-b\n    caller_tenant: B\n    owner: tenant-a\n    owner_tenant: A\n", ""},
		{"MCP resource relationship", "expected_denials:\n  - operation: mcp.resources.read\n    caller: tenant-b\n    caller_tenant: B\n    owner: tenant-a\n    owner_tenant: A\n", ""},
		{"MCP session relationship", "expected_denials:\n  - operation: mcp.sessions.use\n    caller: tenant-b\n    owner: tenant-a\n", ""},
		{"unknown operation", "expected_denials:\n  - operation: mcp.other\n    caller: anonymous\n", "unsupported operation"},
		{"wildcard caller", "expected_denials:\n  - operation: mcp.prompts.get\n    caller: '*'\n", "requires caller: anonymous"},
		{"same caller and owner", "expected_denials:\n  - operation: a2a.tasks.cancel\n    caller: tenant-a\n    owner: tenant-a\n", "distinct caller and owner"},
		{"MCP task anonymous caller", "expected_denials:\n  - operation: mcp.tasks.get\n    caller: anonymous\n    owner: tenant-a\n", "distinct named caller and owner"},
		{"MCP session anonymous caller", "expected_denials:\n  - operation: mcp.sessions.use\n    caller: anonymous\n    owner: tenant-a\n", "distinct named caller and owner"},
		{"task read requires default owner", "expected_denials:\n  - operation: a2a.tasks.get\n    caller: anonymous\n    owner: tenant-a\n", "owner: default"},
		{"unknown field", "expected_denials:\n  - operation: mcp.prompts.get\n    caller: anonymous\n    wildcard: true\n", "field wildcard not found"},
		{"duplicate", "expected_denials:\n  - operation: mcp.prompts.get\n    caller: anonymous\n  - operation: mcp.prompts.get\n    caller: anonymous\n", "duplicate expected_denials"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "batesian.yaml")
			if err := os.WriteFile(path, []byte("target: https://agent.example.com\n"+tt.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if tt.wantError == "" {
				if err != nil || len(cfg.ExpectedDenials) != 1 {
					t.Fatalf("config = %+v, error = %v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("error = %v, want %q", err, tt.wantError)
			}
		})
	}
}

func TestLoadExpectedDenialsRequiresTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "batesian.yaml")
	if err := os.WriteFile(path, []byte("expected_denials:\n  - operation: mcp.prompts.get\n    caller: anonymous\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), "requires a target") {
		t.Fatalf("error = %v, want target requirement", err)
	}
}

func TestLoadCrossAudienceTokenRequiresTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "batesian.yaml")
	if err := os.WriteFile(path, []byte("mcp_cross_audience_token: ${OTHER_RESOURCE_TOKEN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), "requires a target") {
		t.Fatalf("error = %v, want target requirement", err)
	}
	if err := os.WriteFile(path, []byte("target: https://mcp.example.com/mcp\nmcp_cross_audience_token: ${OTHER_RESOURCE_TOKEN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil || cfg.MCPCrossAudienceToken != "${OTHER_RESOURCE_TOKEN}" {
		t.Fatalf("config = %+v, error = %v", cfg, err)
	}
}

func TestLoadWithSource_ReportsDiscoveredParent(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "child")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "batesian.yaml")
	if err := os.WriteFile(path, []byte("protocol: mcp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chdir(t, child)

	cfg, source, err := config.LoadWithSource("")
	if err != nil {
		t.Fatalf("LoadWithSource: %v", err)
	}
	if cfg.Protocol != "mcp" || source != path {
		t.Fatalf("config = %+v, source = %q, want %q", cfg, source, path)
	}
}

func TestLoadWithSource_ReportsExplicitRelativePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.yaml")
	if err := os.WriteFile(path, []byte("protocol: a2a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chdir(t, dir)

	cfg, source, err := config.LoadWithSource("scan.yaml")
	if err != nil {
		t.Fatalf("LoadWithSource: %v", err)
	}
	if cfg.Protocol != "a2a" || source != path {
		t.Fatalf("config = %+v, source = %q, want %q", cfg, source, path)
	}
}

func TestLoad_AutoDiscoveredMalformed(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "batesian.yaml"), []byte("target: [invalid yaml"), 0o644); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	chdir(t, tmp)

	if _, err := config.Load(""); err == nil {
		t.Fatal("expected malformed discovered config to fail")
	}
}

func TestLoad_AutoDiscoversParent(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "child")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatalf("creating child directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(parent, "batesian.yaml"), []byte("protocol: mcp\n"), 0o644); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	chdir(t, child)

	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("loading parent config: %v", err)
	}
	if cfg.Protocol != "mcp" {
		t.Fatalf("protocol = %q, want mcp", cfg.Protocol)
	}
}

func TestLoad_MalformedChildDoesNotUseParent(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "child")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatalf("creating child directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(parent, "batesian.yaml"), []byte("protocol: mcp\n"), 0o644); err != nil {
		t.Fatalf("writing parent config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(child, "batesian.yaml"), []byte("protocol: [invalid"), 0o644); err != nil {
		t.Fatalf("writing child config: %v", err)
	}

	chdir(t, child)

	if _, err := config.Load(""); err == nil {
		t.Fatal("expected malformed child config to fail")
	}
}

func TestLoad_DiscoveredConfigReadError(t *testing.T) {
	tmp := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmp, "batesian.yaml"), 0o755); err != nil {
		t.Fatalf("creating config directory: %v", err)
	}

	chdir(t, tmp)

	if _, err := config.Load(""); err == nil {
		t.Fatal("expected discovered config read error")
	}
}

func TestLoad_DiscoveryStatError(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "child")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatalf("creating child directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(parent, "batesian.yaml"), []byte("protocol: mcp\n"), 0o644); err != nil {
		t.Fatalf("writing parent config: %v", err)
	}
	if err := os.Symlink("batesian.yaml", filepath.Join(child, "batesian.yaml")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	chdir(t, child)

	_, err := config.Load("")
	if err == nil || !strings.Contains(err.Error(), "checking config file") {
		t.Fatalf("expected discovery error, got %v", err)
	}
}

func TestLoad_ExplicitPath(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	content := `
target: https://agent.example.com
protocol: mcp
timeout: 30
output: sarif
token: test-token
skip_tls: true
oob_url: https://oob.example.com
oauth_origins:
  - https://login.example.com
mcp_legacy_oauth_discovery: true
mcp_scope_tools:
  - delete_item
mcp_invoke_tools:
  - read_note
rule_ids:
  - mcp-oauth-audience-002
  - a2a-push-ssrf-001
tags:
  - injection
severities:
  - high
  - critical
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("writing temp config: %v", err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Target != "https://agent.example.com" {
		t.Errorf("target: got %q, want %q", cfg.Target, "https://agent.example.com")
	}
	if cfg.Protocol != "mcp" {
		t.Errorf("protocol: got %q, want mcp", cfg.Protocol)
	}
	if cfg.TimeoutSeconds != 30 {
		t.Errorf("timeout: got %d, want 30", cfg.TimeoutSeconds)
	}
	if cfg.Output != "sarif" {
		t.Errorf("output: got %q, want sarif", cfg.Output)
	}
	if cfg.Token != "test-token" {
		t.Errorf("token: got %q, want test-token", cfg.Token)
	}
	if !cfg.SkipTLS {
		t.Error("expected skip_tls: true")
	}
	if cfg.OOBURL != "https://oob.example.com" {
		t.Errorf("oob_url: got %q", cfg.OOBURL)
	}
	if len(cfg.OAuthOrigins) != 1 || cfg.OAuthOrigins[0] != "https://login.example.com" {
		t.Errorf("oauth_origins: got %v", cfg.OAuthOrigins)
	}
	if !cfg.MCPLegacyOAuthDiscovery {
		t.Error("mcp_legacy_oauth_discovery was not loaded")
	}
	if len(cfg.MCPScopeTools) != 1 || cfg.MCPScopeTools[0] != "delete_item" {
		t.Errorf("mcp_scope_tools: got %v", cfg.MCPScopeTools)
	}
	if len(cfg.MCPInvokeTools) != 1 || cfg.MCPInvokeTools[0] != "read_note" {
		t.Errorf("mcp_invoke_tools: got %v", cfg.MCPInvokeTools)
	}
	if len(cfg.RuleIDs) != 2 {
		t.Errorf("rule_ids: expected 2, got %d", len(cfg.RuleIDs))
	}
	if len(cfg.Tags) != 1 || cfg.Tags[0] != "injection" {
		t.Errorf("tags: expected [injection], got %v", cfg.Tags)
	}
}

func TestLoad_Principals(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	content := `
target: https://agent.example.com
principals:
  - name: tenant-a
    token: token-a
    tenant: A
  - name: tenant-b
    token: token-b
    tenant: B
    headers:
      X-Tenant-Id: B
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("writing temp config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Principals) != 2 {
		t.Fatalf("expected 2 principals, got %d", len(cfg.Principals))
	}
	if cfg.Principals[0].Name != "tenant-a" || cfg.Principals[0].Token != "token-a" || cfg.Principals[0].Tenant != "A" {
		t.Errorf("principal[0] mismatch: %+v", cfg.Principals[0])
	}
	if cfg.Principals[1].Headers["X-Tenant-Id"] != "B" {
		t.Errorf("principal[1] header mismatch: %+v", cfg.Principals[1].Headers)
	}
}

func TestLoad_MCPSubscriptionProbe(t *testing.T) {
	const valid = `target: https://mcp.example.com
principals:
  - name: owner
    token: owner-token
  - name: caller
    token: caller-token
mcp_subscription_probe:
  owner: owner
  caller: caller
  resource_uri: resource://test/disposable
  trigger_tool: update_resource
  trigger_arguments:
    value: changed
`
	path := filepath.Join(t.TempDir(), "batesian.yaml")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil || cfg.MCPSubscriptionProbe == nil ||
		cfg.MCPSubscriptionProbe.TriggerArguments["value"] != "changed" {
		t.Fatalf("probe=%+v err=%v", cfg.MCPSubscriptionProbe, err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing target", strings.Replace(valid, "target: https://mcp.example.com\n", "", 1)},
		{"unknown caller", strings.Replace(valid, "  caller: caller\n", "  caller: other\n", 1)},
		{"relative URI", strings.Replace(valid, "resource://test/disposable", "disposable", 1)},
		{"missing arguments", strings.Replace(valid, "  trigger_arguments:\n    value: changed\n", "", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), "mcp_subscription_probe") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestLoad_MCPMRTRProbe(t *testing.T) {
	const valid = `target: https://mcp.example.com
principals:
  - name: owner
    token: owner-token
  - name: caller
    token: caller-token
mcp_mrtr_probe:
  owner: owner
  caller: caller
  resource_uri: resource://test/private
  request_key: confirm
  response_field: answer
  response_value: approved-form-answer-9271
  expected_text: private-owner-result-8421
`
	path := filepath.Join(t.TempDir(), "batesian.yaml")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil || cfg.MCPMRTRProbe == nil || cfg.MCPMRTRProbe.RequestKey != "confirm" {
		t.Fatalf("probe=%+v err=%v", cfg.MCPMRTRProbe, err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing target", strings.Replace(valid, "target: https://mcp.example.com\n", "", 1)},
		{"same principal", strings.Replace(valid, "  caller: caller\n", "  caller: owner\n", 1)},
		{"relative URI", strings.Replace(valid, "resource://test/private", "private", 1)},
		{"missing key", strings.Replace(valid, "  request_key: confirm\n", "", 1)},
		{"short response", strings.Replace(valid, "approved-form-answer-9271", "short", 1)},
		{"same oracle", strings.Replace(valid, "private-owner-result-8421", "approved-form-answer-9271", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), "mcp_mrtr_probe") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestLoad_MCPEventsPollProbe(t *testing.T) {
	const valid = `target: https://mcp.example.com
principals:
  - name: owner
    token: owner-token
  - name: caller
    token: caller-token
mcp_events_poll_probe:
  owner: owner
  caller: caller
  event_name: private.item.changed
  event_arguments:
    scope: private
  trigger_tool: seed_event
  trigger_arguments:
    value: private-test-marker-12345
  private_marker: private-test-marker-12345
`
	path := filepath.Join(t.TempDir(), "batesian.yaml")
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{"valid", valid, true},
		{"missing target", strings.Replace(valid, "target: https://mcp.example.com\n", "", 1), false},
		{"unknown caller", strings.Replace(valid, "  caller: caller\n", "  caller: unknown\n", 1), false},
		{"missing event", strings.Replace(valid, "  event_name: private.item.changed\n", "", 1), false},
		{"missing arguments", strings.Replace(valid, "  event_arguments:\n    scope: private\n", "", 1), false},
		{"unmarked trigger", strings.Replace(valid, "    value: private-test-marker-12345", "    value: other-value", 1), false},
		{"short marker", strings.ReplaceAll(valid, "private-test-marker-12345", "short"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if tc.valid && (err != nil || cfg.MCPEventsPollProbe == nil) {
				t.Fatalf("probe=%+v err=%v", cfg.MCPEventsPollProbe, err)
			}
			if !tc.valid && (err == nil || !strings.Contains(err.Error(), "mcp_events_poll_probe")) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestLoad_MCPFilesystemSuffixProbe(t *testing.T) {
	const valid = "target: https://mcp.example.com\nmcp_filesystem_suffix_probe:\n  allowed_directory: /srv/disposable\n"
	configPath := filepath.Join(t.TempDir(), "batesian.yaml")
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"valid", valid, true},
		{"missing target", strings.Replace(valid, "target: https://mcp.example.com\n", "", 1), false},
		{"root", strings.Replace(valid, "/srv/disposable", "/", 1), false},
		{"relative", strings.Replace(valid, "/srv/disposable", "srv/disposable", 1), false},
		{"noncanonical", strings.Replace(valid, "/srv/disposable", "/srv/../disposable", 1), false},
		{"quote", strings.Replace(valid, "/srv/disposable", "/srv/disposable'", 1), false},
		{"trailing space", strings.Replace(valid, "/srv/disposable", "'/srv/disposable '", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(configPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(configPath)
			if tc.valid {
				if err != nil || cfg.MCPFilesystemSuffixProbe.AllowedDirectory != "/srv/disposable" {
					t.Fatalf("config=%+v err=%v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "mcp_filesystem_suffix_probe") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestLoad_MCPFetchRobotsProbe(t *testing.T) {
	const valid = "target: https://mcp.example.com\nmcp_fetch_robots_probe:\n  origin: https://canary.example.com\n  private_path: /batesian-canary\n  private_marker: batesian-canary-marker-2026\n"
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"valid", valid, true},
		{"selected variants", valid + "  variants: [backslash, encoded_backslash, path_parameter]\n", true},
		{"unknown variant", valid + "  variants: [slash]\n", false},
		{"duplicate variant", valid + "  variants: [backslash, backslash]\n", false},
		{"missing target", strings.Replace(valid, "target: https://mcp.example.com\n", "", 1), false},
		{"origin path", strings.Replace(valid, "https://canary.example.com", "https://canary.example.com/path", 1), false},
		{"origin userinfo", strings.Replace(valid, "https://canary.example.com", "https://user@canary.example.com", 1), false},
		{"remote plaintext", strings.Replace(valid, "https://canary.example.com", "http://canary.example.com", 1), false},
		{"noncanary path", strings.Replace(valid, "/batesian-canary", "/private", 1), false},
		{"short marker", strings.Replace(valid, "batesian-canary-marker-2026", "short", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "batesian.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if tc.valid {
				if err != nil || cfg.MCPFetchRobotsProbe.Origin != "https://canary.example.com" {
					t.Fatalf("config=%+v err=%v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "mcp_fetch_robots_probe") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestLoad_MCPFetchRobotsRedirectProbe(t *testing.T) {
	const valid = "target: https://mcp.example.com\nmcp_fetch_robots_redirect_probe:\n  origin: https://canary.example.com\n  private_path: /batesian-canary\n  private_marker: batesian-canary-marker-2026\n  redirect_path: /batesian-entry\n"
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"valid", valid, true},
		{"missing target", strings.Replace(valid, "target: https://mcp.example.com\n", "", 1), false},
		{"remote plaintext", strings.Replace(valid, "https://canary.example.com", "http://canary.example.com", 1), false},
		{"private redirect", strings.Replace(valid, "/batesian-entry", "/batesian-canary", 1), false},
		{"disallowed prefix", strings.Replace(valid, "/batesian-entry", "/batesian-canary-entry", 1), false},
		{"redirect URL", strings.Replace(valid, "/batesian-entry", "https://other.example.com", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "batesian.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if tc.valid {
				if err != nil || cfg.MCPFetchRobotsRedirectProbe.RedirectPath != "/batesian-entry" {
					t.Fatalf("config=%+v err=%v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "mcp_fetch_robots_redirect_probe") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestLoad_MCPFilesystemSymlinkProbe(t *testing.T) {
	const valid = "target: https://mcp.example.com\nmcp_filesystem_symlink_probe:\n  allowed_directory: /srv/disposable\n  link_name: outside-link\n  outside_path: /srv/outside/fixture.bin\n  outside_size_bytes: 1536\n"
	configPath := filepath.Join(t.TempDir(), "batesian.yaml")
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"valid", valid, true},
		{"missing target", strings.Replace(valid, "target: https://mcp.example.com\n", "", 1), false},
		{"root", strings.Replace(valid, "/srv/disposable", "/", 1), false},
		{"outside inside", strings.Replace(valid, "/srv/outside/fixture.bin", "/srv/disposable/fixture.bin", 1), false},
		{"noncanonical outside", strings.Replace(valid, "/srv/outside/fixture.bin", "/srv/../outside/fixture.bin", 1), false},
		{"path-shaped link", strings.Replace(valid, "outside-link", "../outside-link", 1), false},
		{"unmatched size", strings.Replace(valid, "1536", "1537", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(configPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(configPath)
			if tc.valid {
				if err != nil || cfg.MCPFilesystemSymlinkProbe.OutsideSizeBytes != 1536 {
					t.Fatalf("config=%+v err=%v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "mcp_filesystem_symlink_probe") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestLoad_A2AGRPCTarget(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"secure", "target: https://agent.example\na2a_grpc_target: grpcs://agent.example:50051\n", true},
		{"loopback", "target: http://127.0.0.1:9999\na2a_grpc_target: grpc://127.0.0.1:50051\n", true},
		{"missing target", "a2a_grpc_target: grpcs://agent.example:50051\n", false},
		{"remote plaintext", "target: https://agent.example\na2a_grpc_target: grpc://agent.example:50051\n", false},
		{"path", "target: https://agent.example\na2a_grpc_target: grpcs://agent.example:50051/path\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "batesian.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if tc.valid {
				if err != nil || cfg.A2AGRPCTarget == "" {
					t.Fatalf("config=%+v err=%v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "a2a_grpc_target") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestLoad_A2ABatchProbe(t *testing.T) {
	const valid = "target: https://agent.example.com\na2a_batch_probe:\n  task_id: disposable-task\n  private_marker: private-marker-93745\n"
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"valid", valid, true},
		{"missing target", strings.Replace(valid, "target: https://agent.example.com\n", "", 1), false},
		{"missing task", strings.Replace(valid, "disposable-task", "", 1), false},
		{"short marker", strings.Replace(valid, "private-marker-93745", "short", 1), false},
		{"task newline", strings.Replace(valid, "disposable-task", "\"task\\nother\"", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "batesian.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if tc.valid {
				if err != nil || cfg.A2ABatchProbe == nil || cfg.A2ABatchProbe.TaskID != "disposable-task" {
					t.Fatalf("config=%+v err=%v", cfg, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "a2a_batch_probe") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestLoad_PrincipalMissingName(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	os.WriteFile(cfgPath, []byte("principals:\n  - token: t\n"), 0644)
	if _, err := config.Load(cfgPath); err == nil {
		t.Error("expected error for nameless principal, got nil")
	}
}

func TestLoad_DuplicatePrincipalName(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	os.WriteFile(cfgPath, []byte("principals:\n  - name: a\n  - name: a\n"), 0644)
	if _, err := config.Load(cfgPath); err == nil {
		t.Error("expected error for duplicate principal name, got nil")
	}
}

func TestLoad_InvalidPath(t *testing.T) {
	_, err := config.Load("/nonexistent/path/batesian.yaml")
	if err == nil {
		t.Error("expected error for nonexistent config path, got nil")
	}
}

func TestLoad_MalformedYAML(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	os.WriteFile(cfgPath, []byte("target: [invalid yaml"), 0644)

	_, err := config.Load(cfgPath)
	if err == nil {
		t.Error("expected error for malformed YAML, got nil")
	}
}

func TestLoad_RejectsUnknownFields(t *testing.T) {
	tests := []struct {
		name    string
		content string
		field   string
	}{
		{"top level", "rule_id: mcp-tool-poison-001\n", "rule_id"},
		{"principal", "principals:\n  - name: tenant-a\n    tokne: secret\n", "tokne"},
		{"merged principal", "principals:\n  - name: tenant-a\n    <<: &defaults\n      tokne: secret\n", "tokne"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(t, tc.content)
			if err == nil || !strings.Contains(err.Error(), "field "+tc.field+" not found") {
				t.Fatalf("expected unknown field error, got %v", err)
			}
		})
	}
}

func TestLoad_RejectsDuplicateFields(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"top level", "protocol: mcp\nprotocol: a2a\n"},
		{"principal", "principals:\n  - name: first\n    name: second\n"},
		{"header", "principals:\n  - name: tenant-a\n    headers:\n      X-Tenant: A\n      X-Tenant: B\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(t, tc.content)
			if err == nil || !strings.Contains(err.Error(), "already defined") {
				t.Fatalf("expected duplicate field error, got %v", err)
			}
		})
	}
}

func TestLoad_RejectsMultipleDocuments(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"valid second document", "protocol: mcp\n---\nprotocol: a2a\n"},
		{"empty second document", "protocol: mcp\n---\n"},
		{"malformed second document", "protocol: mcp\n---\nprotocol: [invalid\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadConfig(t, tc.content); err == nil {
				t.Fatal("expected trailing document to fail")
			}
		})
	}
}

func TestLoad_AllowsEmptyContent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"whitespace", " \n"},
		{"comment", "# defaults only\n"},
		{"empty mapping", "{}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfig(t, tc.content)
			if err != nil {
				t.Fatalf("loading config: %v", err)
			}
			if !reflect.DeepEqual(cfg, &config.Config{}) {
				t.Fatalf("config = %+v, want defaults", cfg)
			}
		})
	}
}

func TestLoad_AllowsAliases(t *testing.T) {
	cfg, err := loadConfig(t, "tags: [&tag auth, *tag]\n")
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	if !reflect.DeepEqual(cfg.Tags, []string{"auth", "auth"}) {
		t.Fatalf("tags = %v, want repeated alias value", cfg.Tags)
	}
}

func TestLoad_InvalidProtocol(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	os.WriteFile(cfgPath, []byte("protocol: grpc\n"), 0644)
	_, err := config.Load(cfgPath)
	if err == nil {
		t.Error("expected error for invalid protocol, got nil")
	}
}

func TestLoad_InvalidOutput(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	os.WriteFile(cfgPath, []byte("output: markdown\n"), 0644)
	_, err := config.Load(cfgPath)
	if err == nil {
		t.Error("expected error for invalid output format, got nil")
	}
}

func TestLoad_InvalidSeverity(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	os.WriteFile(cfgPath, []byte("severities:\n  - high\n  - urgent\n"), 0644)
	_, err := config.Load(cfgPath)
	if err == nil {
		t.Error("expected error for invalid severity level, got nil")
	}
}

func TestLoad_InvalidTimeout(t *testing.T) {
	type testCase struct {
		name    string
		content string
		want    string
	}
	tests := []testCase{
		{name: "negative", content: "timeout: -1\n", want: "invalid timeout: must be greater than zero"},
	}
	if strconv.IntSize == 64 {
		tests = append(tests, testCase{
			name: "overflow", content: "timeout: 9223372037\n",
			want: "invalid timeout: must not exceed 9223372036 seconds",
		})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(t, tc.content)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoad_ZeroTimeoutUsesDefault(t *testing.T) {
	cfg, err := loadConfig(t, "timeout: 0\n")
	if err != nil {
		t.Fatalf("loading config: %v", err)
	}
	if cfg.TimeoutSeconds != 0 {
		t.Fatalf("timeout = %d, want 0", cfg.TimeoutSeconds)
	}
}

func TestLoad_EmptyProtocolAndOutput_AreValid(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	os.WriteFile(cfgPath, []byte("target: https://example.com\n"), 0644)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("empty protocol/output should be valid, got: %v", err)
	}
	if cfg.Protocol != "" || cfg.Output != "" {
		t.Error("expected empty protocol and output defaults")
	}
}

func TestExample_IsValidYAML(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "batesian.yaml")
	if err := os.WriteFile(cfgPath, []byte(config.Example()), 0644); err != nil {
		t.Fatalf("writing example config: %v", err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Example() produced invalid YAML: %v", err)
	}
	if !reflect.DeepEqual(cfg, &config.Config{}) {
		t.Fatalf("example config = %+v, want defaults", cfg)
	}
}

func loadConfig(t *testing.T, content string) (*config.Config, error) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "batesian.yaml")
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	return config.Load(cfgPath)
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	original, err := os.Getwd()
	if err != nil {
		t.Fatalf("getting working directory: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("changing directory: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(original) })
}
