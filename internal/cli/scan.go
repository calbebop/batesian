package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	batesian "github.com/calbebop/batesian"
	attackpkg "github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/auth"
	"github.com/calbebop/batesian/internal/config"
	"github.com/calbebop/batesian/internal/engine"
	"github.com/calbebop/batesian/internal/httpx"
	"github.com/calbebop/batesian/internal/report"
	"github.com/calbebop/batesian/internal/rules"
	"github.com/calbebop/batesian/internal/severity"
	"github.com/spf13/cobra"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run attack rules against a target agent endpoint",
	Long: `Scan executes Batesian attack rules against a target A2A or MCP endpoint.

Each rule performs an active attack and evaluates assertions against
the responses. Findings are output as a table, JSON, or
SARIF for GitHub Security tab integration.

Rules are loaded from the built-in rules directory. Use --rules-dir to
specify an additional directory, or --rule-ids to run specific rules.`,
	Example: `  # Scan an A2A agent with all applicable rules
  batesian scan --target https://agent.example.com

  # Scan with specific rule IDs
  batesian scan --target https://agent.example.com --rule-ids a2a-extcard-unauth-001

  # Scan with SARIF output for GitHub Security tab
  batesian scan --target https://agent.example.com --output sarif > results.sarif

  # Scan MCP only
  batesian scan --target https://mcp-server.example.com --protocol mcp`,
	RunE: runScan,
}

func init() {
	scanCmd.Flags().StringP("protocol", "p", "", "Filter rules by protocol: a2a, mcp (default: all)")
	scanCmd.Flags().StringSlice("rule-ids", nil, "Run only these rule IDs (comma-separated)")
	scanCmd.Flags().StringSlice("severity", nil, "Filter by severity: critical,high,medium,low,info")
	scanCmd.Flags().StringSlice("tags", nil, "Filter by rule tags (comma-separated)")
	scanCmd.Flags().String("rules-dir", "", "Additional rules directory (supplements built-in rules)")
	scanCmd.Flags().String("token", "", "Bearer token for authenticated requests")
	scanCmd.Flags().Int("timeout", 10, "Request timeout in seconds")
	scanCmd.Flags().Int("scan-budget", 0, "Overall rule execution budget in seconds (0 disables)")
	scanCmd.Flags().Bool("skip-tls", false, "Skip TLS certificate verification")
	scanCmd.Flags().String("proxy", "", "Route all requests through an intercepting proxy, e.g. 127.0.0.1:8080 (default: honor HTTPS_PROXY/HTTP_PROXY/NO_PROXY); usually paired with --skip-tls")
	scanCmd.Flags().String("a2a-grpc-target", "", "Opt in to A2A gRPC checks at this card-advertised grpc:// loopback or grpcs:// host:port")
	scanCmd.Flags().StringSlice("oauth-origin", nil, "Allow target-advertised OAuth endpoints on this exact additional origin (comma-separated)")
	scanCmd.Flags().Bool("mcp-legacy-oauth-discovery", false, "Allow same-origin OAuth discovery without MCP protected-resource metadata")
	scanCmd.Flags().StringSlice("mcp-scope-tool", nil, "Allow calls to this tool and assert the limited principal lacks its required scope (comma-separated)")
	scanCmd.Flags().StringSlice("mcp-invoke-tool", nil, "Allow traversal and task rules to call this exact MCP tool name (comma-separated)")
	scanCmd.Flags().String("oob-url", "", "External OOB server URL (default: start a local listener automatically)")
	scanCmd.Flags().String("config", "", "Path to batesian.yaml config file (default: auto-discover)")
	scanCmd.Flags().Bool("no-config", false, "Ignore config files; use flags and environment variables only")
	// OAuth token acquisition.
	scanCmd.Flags().String("token-url", "", "OAuth 2.0 token endpoint URL")
	scanCmd.Flags().String("client-id", "", "OAuth 2.0 client ID (used with --token-url or --auth-url)")
	scanCmd.Flags().String("client-secret", "", "OAuth 2.0 client secret (client credentials flow only; default: BATESIAN_CLIENT_SECRET)")
	scanCmd.Flags().StringSlice("oauth-scopes", nil, "OAuth 2.0 scopes to request (comma-separated)")
	scanCmd.Flags().String("oauth-audience", "", "OAuth 2.0 audience (Auth0/Okta-style)")
	scanCmd.Flags().String("oauth-resource", "", "OAuth resource URI (defaults to the MCP target when MCP rules are selected)")
	// Interactive PKCE flow.
	scanCmd.Flags().String("auth-url", "", "OAuth 2.0 authorization endpoint URL (enables PKCE flow)")
	scanCmd.Flags().String("oauth-issuer", "", "Exact authorization server issuer from OAuth metadata (PKCE callback validation)")
	scanCmd.Flags().Int("redirect-port", 9876, "Local TCP port for the OAuth callback listener (PKCE flow)")
	scanCmd.Flags().Bool("no-browser", false, "Do not auto-open the browser for PKCE consent (print URL only)")
	// Rule-scoped flag for mcp-oauth-audience-002: expected JWT `aud` claim of the
	// target MCP resource server. Distinct from --oauth-audience, which is a
	// request-time parameter used during AS token acquisition (Auth0/Okta dialect).
	scanCmd.Flags().String("audience-claim", "", "Expected JWT aud value for the target MCP server (used by mcp-oauth-audience-002)")
	// Multi-principal identities for cross-tenant / handoff chained rules.
	// Repeatable; appended to any principals defined in the config file.
	scanCmd.Flags().StringArray("principal", nil, "Extra identity as name=...,token=...,tenant=...,header=Name:Value (repeatable, and header= repeats per identity; for multi-tenant rules)")
	scanCmd.Flags().Bool("no-coalesce", false, "Do not coalesce overlapping findings from rules in the same vulnerability class")
	scanCmd.Flags().Bool("dry-run", false, "Print the requests each rule would send and exit without sending any traffic")
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) (runErr error) {
	configPath, _ := cmd.Flags().GetString("config")
	noConfig, _ := cmd.Flags().GetBool("no-config")
	if noConfig && cmd.Flags().Changed("config") {
		return fmt.Errorf("--config and --no-config cannot be used together")
	}
	var cfg *config.Config
	var configSource string
	if noConfig {
		cfg = &config.Config{}
	} else {
		var err error
		cfg, configSource, err = config.LoadWithSource(configPath)
		if err != nil {
			return fmt.Errorf("loading configuration: %w", err)
		}
	}

	target, _ := cmd.Flags().GetString("target")
	outputFmt, _ := cmd.Flags().GetString("output")
	verbose, _ := cmd.Flags().GetBool("verbose")
	protocol, _ := cmd.Flags().GetString("protocol")
	ruleIDs, _ := cmd.Flags().GetStringSlice("rule-ids")
	severities, _ := cmd.Flags().GetStringSlice("severity")
	tags, _ := cmd.Flags().GetStringSlice("tags")
	rulesDir, _ := cmd.Flags().GetString("rules-dir")
	token, _ := cmd.Flags().GetString("token")
	tokenURL, _ := cmd.Flags().GetString("token-url")
	authURL, _ := cmd.Flags().GetString("auth-url")
	oauthIssuer, _ := cmd.Flags().GetString("oauth-issuer")
	clientID, _ := cmd.Flags().GetString("client-id")
	clientSecret, _ := cmd.Flags().GetString("client-secret")
	if clientSecret == "" && clientID != "" && tokenURL != "" && authURL == "" {
		clientSecret = os.Getenv("BATESIAN_CLIENT_SECRET")
	}
	oauthScopes, _ := cmd.Flags().GetStringSlice("oauth-scopes")
	oauthAudience, _ := cmd.Flags().GetString("oauth-audience")
	oauthResource, _ := cmd.Flags().GetString("oauth-resource")
	timeoutSecs, _ := cmd.Flags().GetInt("timeout")
	scanBudgetSecs, _ := cmd.Flags().GetInt("scan-budget")
	skipTLS, _ := cmd.Flags().GetBool("skip-tls")
	proxy, _ := cmd.Flags().GetString("proxy")
	a2aGRPCTarget, _ := cmd.Flags().GetString("a2a-grpc-target")
	oauthOrigins, _ := cmd.Flags().GetStringSlice("oauth-origin")
	legacyOAuthDiscovery, _ := cmd.Flags().GetBool("mcp-legacy-oauth-discovery")
	mcpScopeTools, _ := cmd.Flags().GetStringSlice("mcp-scope-tool")
	mcpInvokeTools, _ := cmd.Flags().GetStringSlice("mcp-invoke-tool")
	oobURL, _ := cmd.Flags().GetString("oob-url")
	audienceClaim, _ := cmd.Flags().GetString("audience-claim")
	principalFlags, _ := cmd.Flags().GetStringArray("principal")
	dryRun, _ := cmd.Flags().GetBool("dry-run")

	if target == "" {
		target = cfg.Target
	}
	if len(cfg.ExpectedDenials) > 0 && target != cfg.Target {
		return errors.New("expected_denials cannot be used with a different --target")
	}
	if cfg.MCPSubscriptionProbe != nil && target != cfg.Target {
		return errors.New("mcp_subscription_probe cannot be used with a different --target")
	}
	if cfg.MCPEventsPollProbe != nil && target != cfg.Target {
		return errors.New("mcp_events_poll_probe cannot be used with a different --target")
	}
	if cfg.MCPMRTRProbe != nil && target != cfg.Target {
		return errors.New("mcp_mrtr_probe cannot be used with a different --target")
	}
	if cfg.MCPFilesystemSuffixProbe != nil && target != cfg.Target {
		return errors.New("mcp_filesystem_suffix_probe cannot be used with a different --target")
	}
	if cfg.MCPFilesystemSymlinkProbe != nil && target != cfg.Target {
		return errors.New("mcp_filesystem_symlink_probe cannot be used with a different --target")
	}
	if cfg.MCPFetchRobotsProbe != nil && target != cfg.Target {
		return errors.New("mcp_fetch_robots_probe cannot be used with a different --target")
	}
	if cfg.MCPFetchRobotsRedirectProbe != nil && target != cfg.Target {
		return errors.New("mcp_fetch_robots_redirect_probe cannot be used with a different --target")
	}
	if cfg.MCPCrossAudienceToken != "" && target != cfg.Target {
		return errors.New("mcp_cross_audience_token cannot be used with a different --target")
	}
	if cfg.A2AGRPCTarget != "" && target != cfg.Target && !cmd.Flags().Changed("a2a-grpc-target") {
		return errors.New("a2a_grpc_target cannot be used with a different --target")
	}
	if cfg.A2ABatchProbe != nil && target != cfg.Target {
		return errors.New("a2a_batch_probe cannot be used with a different --target")
	}
	redactor := newOutputRedactor(target)
	for _, raw := range []string{authURL, tokenURL, oauthIssuer, proxy, cfg.Proxy, oobURL, cfg.OOBURL} {
		redactor.addURL(raw)
	}
	for _, raw := range oauthOrigins {
		redactor.addURL(raw)
	}
	for _, raw := range cfg.OAuthOrigins {
		redactor.addURL(raw)
	}
	redactor.addSecret(clientSecret)
	if cfg.A2ABatchProbe != nil {
		redactor.addSecret(cfg.A2ABatchProbe.TaskID)
		redactor.addSecret(cfg.A2ABatchProbe.PrivateMarker)
	}
	if cfg.MCPEventsPollProbe != nil {
		redactor.addSecret(cfg.MCPEventsPollProbe.PrivateMarker)
	}
	if cfg.MCPMRTRProbe != nil {
		redactor.addSecret(cfg.MCPMRTRProbe.ResponseValue)
		redactor.addSecret(cfg.MCPMRTRProbe.ExpectedText)
		redactor.addURL(cfg.MCPMRTRProbe.ResourceURI)
	}
	if token == "" {
		token = firstNonEmpty(cfg.Token, os.Getenv("BATESIAN_TOKEN"))
	}
	redactor.addSecret(token)
	for _, principal := range cfg.Principals {
		if token, err := configPrincipalToken(principal.Token); err == nil {
			redactor.addSecret(token)
		}
		for name, value := range principal.Headers {
			redactor.addCredentialHeader(name, value)
		}
	}
	scanStarted := false
	defer func() {
		if runErr != nil && configSource != "" && !scanStarted {
			runErr = fmt.Errorf("scan with config %s: %w", redactor.text(configSource), runErr)
		}
		runErr = redactor.err(runErr)
	}()
	// Cobra's default cannot distinguish an omitted flag from explicit "table".
	outputFmt = effectiveOutput(cmd.Flags().Changed("output"), outputFmt, cfg.Output)
	format, err := report.ParseFormat(outputFmt)
	if err != nil {
		return err
	}
	statusOut := os.Stdout
	if format == report.FormatJSON || format == report.FormatSARIF {
		statusOut = os.Stderr
	}
	printer := report.New(statusOut, verbose)
	printer.Banner()
	switch {
	case noConfig:
		printer.Info("Config disabled (--no-config)")
	case configSource != "":
		printer.Info("Loaded config: " + redactor.text(configSource))
	default:
		printer.Info("No config file loaded")
	}
	if protocol == "" {
		protocol = cfg.Protocol
	}
	if len(ruleIDs) == 0 {
		ruleIDs = cfg.RuleIDs
	}
	if len(severities) == 0 {
		severities = cfg.Severities
	}
	if len(tags) == 0 {
		tags = cfg.Tags
	}
	if rulesDir == "" {
		rulesDir = cfg.RulesDir
	}
	timeoutSecs = effectiveTimeout(cmd.Flags().Changed("timeout"), timeoutSecs, cfg.TimeoutSeconds)
	timeout, err := requestTimeout(timeoutSecs)
	if err != nil {
		return err
	}
	if !cmd.Flags().Changed("scan-budget") {
		scanBudgetSecs = cfg.ScanBudgetSeconds
	}
	scanBudget, err := scanBudgetDuration(scanBudgetSecs)
	if err != nil {
		return err
	}
	skipTLS = effectiveSkipTLS(cmd.Flags().Changed("skip-tls"), skipTLS, cfg.SkipTLS)
	// An explicit empty proxy overrides the config.
	if !cmd.Flags().Changed("proxy") {
		proxy = cfg.Proxy
	}
	if !cmd.Flags().Changed("a2a-grpc-target") {
		a2aGRPCTarget = cfg.A2AGRPCTarget
	}
	if a2aGRPCTarget != "" {
		if _, err := attackpkg.ParseA2AGRPCTarget(a2aGRPCTarget); err != nil {
			return fmt.Errorf("invalid --a2a-grpc-target: %w", err)
		}
	}
	oauthOrigins = effectiveOAuthOrigins(cmd.Flags().Changed("oauth-origin"), oauthOrigins, cfg.OAuthOrigins)
	if !cmd.Flags().Changed("mcp-legacy-oauth-discovery") {
		legacyOAuthDiscovery = cfg.MCPLegacyOAuthDiscovery
	}
	if err := attackpkg.ValidateOAuthOrigins(oauthOrigins); err != nil {
		return err
	}
	mcpScopeTools = effectiveMCPScopeTools(cmd.Flags().Changed("mcp-scope-tool"), mcpScopeTools, cfg.MCPScopeTools)
	mcpInvokeTools = effectiveMCPInvokeTools(cmd.Flags().Changed("mcp-invoke-tool"), mcpInvokeTools, cfg.MCPInvokeTools)
	// Reject invalid proxies before running rules.
	if _, err := httpx.ProxyFunc(proxy); err != nil {
		return err
	}
	if oobURL == "" {
		oobURL = cfg.OOBURL
	}
	if audienceClaim == "" {
		audienceClaim = cfg.AudienceClaim
	}
	var crossAudienceToken string
	if cfg.MCPCrossAudienceToken != "" {
		crossAudienceToken, err = configPrincipalToken(cfg.MCPCrossAudienceToken)
		if err != nil {
			return fmt.Errorf("mcp_cross_audience_token: %w", err)
		}
		redactor.addSecret(crossAudienceToken)
	}

	principals, perr := buildPrincipals(cfg.Principals, principalFlags)
	if perr != nil {
		return perr
	}
	for _, principal := range principals {
		redactor.addSecret(principal.Token)
		for name, value := range principal.Headers {
			redactor.addCredentialHeader(name, value)
		}
	}
	expectedDenials, err := buildExpectedDenials(cfg.ExpectedDenials, principals)
	if err != nil {
		return err
	}
	var subscriptionProbe *attackpkg.MCPSubscriptionProbe
	if p := cfg.MCPSubscriptionProbe; p != nil {
		subscriptionProbe = &attackpkg.MCPSubscriptionProbe{
			Owner: p.Owner, Caller: p.Caller, ResourceURI: p.ResourceURI,
			TriggerTool: p.TriggerTool, TriggerArguments: p.TriggerArguments,
		}
	}
	var eventsPollProbe *attackpkg.MCPEventsPollProbe
	if p := cfg.MCPEventsPollProbe; p != nil {
		eventsPollProbe = &attackpkg.MCPEventsPollProbe{
			Owner: p.Owner, Caller: p.Caller, EventName: p.EventName,
			EventArguments: p.EventArguments, TriggerTool: p.TriggerTool,
			TriggerArguments: p.TriggerArguments, PrivateMarker: p.PrivateMarker,
		}
	}
	var mrtrProbe *attackpkg.MCPMRTRProbe
	if p := cfg.MCPMRTRProbe; p != nil {
		mrtrProbe = &attackpkg.MCPMRTRProbe{
			Owner: p.Owner, Caller: p.Caller, ResourceURI: p.ResourceURI,
			RequestKey: p.RequestKey, ResponseField: p.ResponseField,
			ResponseValue: p.ResponseValue, ExpectedText: p.ExpectedText,
		}
	}
	var filesystemSuffixProbe *attackpkg.MCPFilesystemSuffixProbe
	if p := cfg.MCPFilesystemSuffixProbe; p != nil {
		filesystemSuffixProbe = &attackpkg.MCPFilesystemSuffixProbe{AllowedDirectory: p.AllowedDirectory}
	}
	var filesystemSymlinkProbe *attackpkg.MCPFilesystemSymlinkProbe
	if p := cfg.MCPFilesystemSymlinkProbe; p != nil {
		filesystemSymlinkProbe = &attackpkg.MCPFilesystemSymlinkProbe{
			AllowedDirectory: p.AllowedDirectory, LinkName: p.LinkName,
			OutsidePath: p.OutsidePath, OutsideSizeBytes: p.OutsideSizeBytes,
		}
	}
	var fetchRobotsProbe *attackpkg.MCPFetchRobotsProbe
	if p := cfg.MCPFetchRobotsProbe; p != nil {
		fetchRobotsProbe = &attackpkg.MCPFetchRobotsProbe{
			Origin: p.Origin, PrivatePath: p.PrivatePath, PrivateMarker: p.PrivateMarker,
			Variants: p.Variants,
		}
	}
	var fetchRobotsRedirectProbe *attackpkg.MCPFetchRobotsRedirectProbe
	if p := cfg.MCPFetchRobotsRedirectProbe; p != nil {
		fetchRobotsRedirectProbe = &attackpkg.MCPFetchRobotsRedirectProbe{
			Origin: p.Origin, PrivatePath: p.PrivatePath,
			PrivateMarker: p.PrivateMarker, RedirectPath: p.RedirectPath,
		}
	}
	var a2aBatchProbe *attackpkg.A2ABatchProbe
	if p := cfg.A2ABatchProbe; p != nil {
		a2aBatchProbe = &attackpkg.A2ABatchProbe{TaskID: p.TaskID, PrivateMarker: p.PrivateMarker}
	}

	loaded, err := loadRules(batesian.RulesFS(), rulesDir)
	if err != nil {
		return err
	}

	if target == "" {
		return fmt.Errorf("--target is required")
	}
	if err := validateTargetURL(target); err != nil {
		return err
	}

	filtered, err := selectScanRules(loaded, protocol, severities, tags, ruleIDs)
	if err != nil {
		return err
	}
	if oauthResource == "" && selectsMCP(filtered) {
		oauthResource, err = resourceFromTarget(target)
		if err != nil {
			return err
		}
	} else if oauthResource != "" {
		oauthResource, err = canonicalOAuthResource(oauthResource)
		if err != nil {
			return err
		}
	}

	if err := validateOAuthAcquisition(token, authURL, tokenURL, oauthIssuer, clientID, clientSecret, oauthScopes, oauthAudience); err != nil {
		return err
	}

	// Dry runs skip OAuth and preview rules without authentication.
	if token == "" && dryRun {
		if tokenURL != "" || authURL != "" {
			fmt.Fprintln(os.Stderr, "dry run: skipping OAuth token acquisition; rules preview as unauthenticated")
		}
	}

	if token == "" && !dryRun {
		redirectPort, _ := cmd.Flags().GetInt("redirect-port")
		noBrowser, _ := cmd.Flags().GetBool("no-browser")

		switch {
		case authURL != "" && clientID != "" && tokenURL != "":
			tok, err := fetchOAuthTokenPKCE(cmd.Context(), authURL, tokenURL, oauthIssuer, clientID, oauthScopes, oauthAudience, oauthResource, timeout, proxy, skipTLS, redirectPort, !noBrowser)
			if err != nil {
				return fmt.Errorf("OAuth PKCE flow failed: %w", err)
			}
			token = tok
			redactor.addSecret(token)
		case clientID != "" && tokenURL != "":
			tok, err := fetchOAuthToken(cmd.Context(), tokenURL, clientID, clientSecret, oauthScopes, oauthAudience, oauthResource, timeout, proxy, skipTLS)
			if err != nil {
				return fmt.Errorf("OAuth token acquisition failed: %w", err)
			}
			token = tok
			redactor.addSecret(token)
		}
	}

	displayTarget := redactor.displayTarget()
	printer.ProbeHeader(displayTarget, coalesceProtocol(protocol))

	printer.Info(fmt.Sprintf("Running %d rule(s) against %s", len(filtered), displayTarget))
	if verbose {
		for _, r := range filtered {
			printer.Verbose(fmt.Sprintf("  [%s] %s", r.Info.Severity, r.ID))
		}
	}

	opts := attackpkg.Options{
		OOBListenerURL:              oobURL,
		Token:                       token,
		TimeoutSeconds:              timeoutSecs,
		SkipTLS:                     skipTLS,
		Proxy:                       proxy,
		A2AGRPCTarget:               a2aGRPCTarget,
		A2ABatchProbe:               a2aBatchProbe,
		OAuthOrigins:                oauthOrigins,
		MCPLegacyOAuthDiscovery:     legacyOAuthDiscovery,
		MCPScopeTools:               mcpScopeTools,
		MCPInvokeTools:              mcpInvokeTools,
		MCPSubscriptionProbe:        subscriptionProbe,
		MCPEventsPollProbe:          eventsPollProbe,
		MCPMRTRProbe:                mrtrProbe,
		MCPFilesystemSuffixProbe:    filesystemSuffixProbe,
		MCPFilesystemSymlinkProbe:   filesystemSymlinkProbe,
		MCPFetchRobotsProbe:         fetchRobotsProbe,
		MCPFetchRobotsRedirectProbe: fetchRobotsRedirectProbe,
		Verbose:                     verbose,
		AudienceClaim:               audienceClaim,
		MCPCrossAudienceToken:       crossAudienceToken,
		Principals:                  principals,
		ExpectedDenials:             expectedDenials,
	}

	var recorder *attackpkg.Recorder
	if dryRun {
		recorder = &attackpkg.Recorder{}
		opts.DryRun = true
		opts.Recorder = recorder
	}

	eng := engine.New(opts)
	ctx := cmd.Context()
	scanStarted = true
	var results []engine.RunResult
	if dryRun {
		results = eng.Run(ctx, target, filtered)
	} else {
		results = eng.RunWithBudget(ctx, target, filtered, scanBudget)
	}

	if dryRun {
		// No traffic was sent; report the recorded request plan instead of findings.
		printDryRunPlan(os.Stdout, target, recorder, redactor)
		return nil
	}
	var outcomes []scanJSONRuleOutcome
	if format == report.FormatJSON {
		outcomes = redactor.ruleOutcomes(results)
	}

	noCoalesce, _ := cmd.Flags().GetBool("no-coalesce")
	if !noCoalesce {
		results = engine.Coalesce(results)
	}
	results = redactor.results(results)

	switch format {
	case report.FormatSARIF:
		return report.WriteSARIF(os.Stdout, results, attackpkg.Version, displayTarget)
	case report.FormatJSON:
		// The machine-readable payload always goes to stdout; status/banner
		// output (above) goes to stderr so `batesian scan --output json | jq`
		// receives clean JSON.
		doc, err := buildScanJSON(scanJSONInput{
			Target: displayTarget, Reported: results, Outcomes: outcomes,
			Loaded: loaded, Supplemental: rulesDir != "",
		})
		if err != nil {
			return err
		}
		return report.New(os.Stdout, verbose).PrintJSON(doc)
	default:
		return printer.PrintScanSummary(results)
	}
}

// loadRules loads built-ins and optional supplements, rejecting incomplete packs.
func loadRules(builtins fs.FS, extraDir string) ([]*rules.Rule, error) {
	loaded, warns, err := rules.LoadFS(builtins)
	if err != nil {
		return nil, fmt.Errorf("loading built-in rules: %w", err)
	}
	if err := ruleWarningsError("built-in rules", warns); err != nil {
		return nil, err
	}
	builtinsCount := len(loaded)

	if extraDir != "" {
		extra, extraWarns, extraErr := rules.LoadDir(extraDir)
		if extraErr != nil {
			return nil, fmt.Errorf("loading extra rules from %s: %w", extraDir, extraErr)
		}
		if err := ruleWarningsError("extra rules from "+extraDir, extraWarns); err != nil {
			return nil, err
		}
		loaded = append(loaded, extra...)
	}
	if err := rules.ValidateUniqueIDs(loaded); err != nil {
		return nil, fmt.Errorf("loading rule catalogs: %w", err)
	}
	protocolByType := make(map[string]string, builtinsCount)
	for _, rule := range loaded[:builtinsCount] {
		protocolByType[rule.Attack.Type] = rule.Attack.Protocol
	}
	for _, rule := range loaded {
		if _, ok := attackpkg.Resolve(rule.Attack.Type); !ok {
			return nil, fmt.Errorf("loading rule catalogs: rule %q has unregistered attack.type %q", rule.ID, rule.Attack.Type)
		}
		if protocol, ok := protocolByType[rule.Attack.Type]; ok && protocol != rule.Attack.Protocol {
			return nil, fmt.Errorf("loading rule catalogs: rule %q uses attack.type %q for %s, want %s",
				rule.ID, rule.Attack.Type, rule.Attack.Protocol, protocol)
		}
	}

	return loaded, nil
}

func ruleWarningsError(source string, warns []rules.LoadWarning) error {
	if len(warns) == 0 {
		return nil
	}

	errList := make([]error, 0, len(warns))
	for _, warning := range warns {
		errList = append(errList, fmt.Errorf("%s: %w", warning.Path, warning.Err))
	}
	return fmt.Errorf("%s contain invalid files: %w", source, errors.Join(errList...))
}

func selectScanRules(loaded []*rules.Rule, protocol string, severities, tags, ids []string) ([]*rules.Rule, error) {
	if err := rules.ValidateUniqueIDs(loaded); err != nil {
		return nil, err
	}
	protocols, err := parseProtocols(protocol)
	if err != nil {
		return nil, err
	}
	severities, err = normalizeSeverities(severities)
	if err != nil {
		return nil, err
	}
	knownIDs := make([]string, 0, len(loaded))
	var knownTags []string
	for _, rule := range loaded {
		knownIDs = append(knownIDs, rule.ID)
		knownTags = append(knownTags, rule.Info.Tags...)
	}
	ids, err = normalizeKnownSelectors(ids, knownIDs, "rule ID")
	if err != nil {
		return nil, err
	}
	tags, err = normalizeKnownSelectors(tags, knownTags, "tag")
	if err != nil {
		return nil, err
	}
	filter := &rules.Filter{
		Protocols:  protocols,
		Severities: severities,
		Tags:       tags,
		IDs:        ids,
	}
	selected := filter.Apply(loaded)
	if len(selected) == 0 {
		return nil, errors.New("no rules matched the current filters; check --protocol, --rule-ids, --severity, --tags")
	}
	return selected, nil
}

// coalesceProtocol returns "a2a/mcp" when protocol is empty.
func coalesceProtocol(p string) string {
	if p == "" {
		return "a2a + mcp"
	}
	return p
}

func parseProtocols(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	raw := strings.Split(p, ",")
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		value := strings.ToLower(strings.TrimSpace(v))
		if value != "a2a" && value != "mcp" {
			return nil, fmt.Errorf("unknown protocol %q; supported: a2a, mcp", strings.TrimSpace(v))
		}
		out = append(out, value)
	}
	return out, nil
}

func normalizeSeverities(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		canonical := severity.Canonical(value)
		if canonical == "" {
			return nil, fmt.Errorf("unknown severity %q; supported: %s", strings.TrimSpace(value), severity.List())
		}
		out = append(out, canonical)
	}
	return out, nil
}

func normalizeKnownSelectors(values, known []string, label string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		matched := ""
		for _, candidate := range known {
			if strings.EqualFold(value, strings.TrimSpace(candidate)) {
				matched = candidate
				break
			}
		}
		if matched == "" {
			return nil, fmt.Errorf("unknown %s %q", label, value)
		}
		out = append(out, matched)
	}
	return out, nil
}

// buildPrincipals merges principals from the config file with any supplied via
// repeatable --principal flags (config first, then flags appended), parsing the
// flag form and rejecting duplicate names so chained rules can reference each
// identity unambiguously.
func buildPrincipals(cfgPrincipals []config.PrincipalConfig, flags []string) ([]attackpkg.Principal, error) {
	var out []attackpkg.Principal
	seen := map[string]bool{}

	add := func(p attackpkg.Principal) error {
		if p.Name == "" {
			return fmt.Errorf("principal is missing a name")
		}
		if seen[p.Name] {
			return fmt.Errorf("duplicate principal name %q", p.Name)
		}
		seen[p.Name] = true
		out = append(out, p)
		return nil
	}

	for _, c := range cfgPrincipals {
		token, err := configPrincipalToken(c.Token)
		if err != nil {
			return nil, fmt.Errorf("principal %q: %w", c.Name, err)
		}
		if err := add(attackpkg.Principal{Name: c.Name, Token: token, Tenant: c.Tenant, Headers: c.Headers}); err != nil {
			return nil, err
		}
	}
	for _, raw := range flags {
		p, err := parsePrincipalFlag(raw)
		if err != nil {
			return nil, err
		}
		if err := add(p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func buildExpectedDenials(entries []config.ExpectedDenialConfig, principals []attackpkg.Principal) ([]attackpkg.ExpectedDenial, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	byName := make(map[string]attackpkg.Principal, len(principals))
	for _, principal := range principals {
		if principal.Name == "anonymous" || principal.Name == "default" {
			return nil, fmt.Errorf("principal name %q is reserved by expected_denials", principal.Name)
		}
		byName[principal.Name] = principal
	}
	out := make([]attackpkg.ExpectedDenial, 0, len(entries))
	for i, entry := range entries {
		if entry.Operation == attackpkg.A2ATasksCancel || entry.Operation == attackpkg.A2APushConfigsWrite ||
			entry.Operation == attackpkg.A2APushConfigsRead || entry.Operation == attackpkg.A2APushConfigsList ||
			entry.Operation == attackpkg.A2APushConfigsDelete || entry.Operation == attackpkg.MCPTasksGet ||
			entry.Operation == attackpkg.MCPTasksUpdate || entry.Operation == attackpkg.MCPTasksCancel ||
			entry.Operation == attackpkg.MCPResourcesRead || entry.Operation == attackpkg.MCPSessionUse {
			owner, ok := byName[entry.Owner]
			if !ok {
				return nil, fmt.Errorf("expected_denials[%d]: unknown owner principal %q", i, entry.Owner)
			}
			if entry.OwnerTenant != "" && entry.OwnerTenant != owner.Tenant {
				return nil, fmt.Errorf("expected_denials[%d]: owner_tenant does not match principal %q", i, entry.Owner)
			}
			if entry.Caller != "anonymous" {
				caller, ok := byName[entry.Caller]
				if !ok {
					return nil, fmt.Errorf("expected_denials[%d]: unknown caller principal %q", i, entry.Caller)
				}
				if entry.CallerTenant != "" && entry.CallerTenant != caller.Tenant {
					return nil, fmt.Errorf("expected_denials[%d]: caller_tenant does not match principal %q", i, entry.Caller)
				}
			}
		}
		out = append(out, attackpkg.ExpectedDenial{
			Operation: entry.Operation, Caller: entry.Caller, CallerTenant: entry.CallerTenant,
			Owner: entry.Owner, OwnerTenant: entry.OwnerTenant,
		})
	}
	return out, nil
}

func configPrincipalToken(raw string) (string, error) {
	if !strings.HasPrefix(raw, "${") {
		return raw, nil
	}
	if !strings.HasSuffix(raw, "}") {
		return "", errors.New("invalid token environment reference")
	}
	name := raw[2 : len(raw)-1]
	if name == "" {
		return "", errors.New("invalid token environment reference")
	}
	for i, ch := range name {
		letter := ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z'
		if !letter && ch != '_' && (i == 0 || ch < '0' || ch > '9') {
			return "", errors.New("invalid token environment reference")
		}
	}
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return "", fmt.Errorf("token environment variable %s is unset or empty", name)
	}
	return value, nil
}

// parsePrincipalFlag parses comma-separated name, token, tenant, and repeatable
// header fields. Header values may contain colons; values containing commas must
// use the config file.
func parsePrincipalFlag(raw string) (attackpkg.Principal, error) {
	var p attackpkg.Principal
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return p, errors.New("invalid --principal segment; expected key=value")
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "name":
			p.Name = v
		case "token":
			p.Token = v
		case "tenant":
			p.Tenant = v
		case "header":
			hk, hv, found := strings.Cut(v, ":")
			hk = strings.TrimSpace(hk)
			if !found || hk == "" {
				return p, errors.New("invalid --principal header; expected header=Name:Value")
			}
			if p.Headers == nil {
				p.Headers = map[string]string{}
			}
			p.Headers[hk] = strings.TrimSpace(hv)
		case "headers":
			// The config file spells this as a `headers:` map, so it is the first
			// thing an operator tries here.
			return p, fmt.Errorf("use header=Name:Value (repeatable) rather than headers= in --principal")
		default:
			return p, errors.New("unknown --principal key (valid: name, token, tenant, header)")
		}
	}
	if p.Name == "" {
		return p, errors.New("--principal is missing name=")
	}
	return p, nil
}

func validateOAuthAcquisition(token, authURL, tokenURL, issuer, clientID, clientSecret string, scopes []string, audience string) error {
	if issuer != "" && authURL == "" {
		return fmt.Errorf("--oauth-issuer requires --auth-url for the PKCE flow")
	}
	if token != "" {
		return nil
	}
	if authURL != "" {
		if clientID == "" || tokenURL == "" {
			return fmt.Errorf("--auth-url requires --client-id and --token-url for the PKCE flow")
		}
		return nil
	}
	configured := tokenURL != "" || clientID != "" || clientSecret != "" || len(scopes) > 0 || audience != ""
	if configured && (clientID == "" || tokenURL == "") {
		return fmt.Errorf("OAuth token acquisition requires --client-id and --token-url")
	}
	return nil
}

// firstNonEmpty returns the first non-empty string from the arguments.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// effectiveTimeout lets an explicit flag override the config value.
func effectiveTimeout(flagChanged bool, flagVal, cfgVal int) int {
	if !flagChanged && cfgVal != 0 {
		return cfgVal
	}
	return flagVal
}

// effectiveOutput lets an explicit flag override the configured format.
func effectiveOutput(flagChanged bool, flagVal, cfgVal string) string {
	if flagChanged {
		return flagVal
	}
	if cfgVal != "" {
		return cfgVal
	}
	return flagVal
}

// effectiveSkipTLS lets an explicit flag, including false, override the config.
func effectiveSkipTLS(flagChanged, flagVal, cfgVal bool) bool {
	if flagChanged {
		return flagVal
	}
	return cfgVal
}

func effectiveOAuthOrigins(flagChanged bool, flagVal, cfgVal []string) []string {
	if flagChanged {
		return flagVal
	}
	return cfgVal
}

func effectiveMCPScopeTools(flagChanged bool, flagVal, cfgVal []string) []string {
	if flagChanged {
		return flagVal
	}
	return cfgVal
}

func effectiveMCPInvokeTools(flagChanged bool, flagVal, cfgVal []string) []string {
	if flagChanged {
		return flagVal
	}
	return cfgVal
}

// fetchOAuthToken acquires a bearer token via client credentials grant.
func fetchOAuthToken(ctx context.Context, tokenURL, clientID, clientSecret string, scopes []string, audience, resource string, timeout time.Duration, proxy string, skipTLS bool) (string, error) {
	tok, err := auth.FetchClientCredentialsToken(ctx, auth.ClientCredentialsConfig{
		TokenURL:     tokenURL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       scopes,
		Audience:     audience,
		Resource:     resource,
		Timeout:      timeout,
		Proxy:        proxy,
		SkipTLS:      skipTLS,
	})
	if err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// fetchOAuthTokenPKCE runs the interactive authorization-code flow.
func fetchOAuthTokenPKCE(ctx context.Context, authURL, tokenURL, issuer, clientID string, scopes []string, audience, resource string, timeout time.Duration, proxy string, skipTLS bool, redirectPort int, openBrowser bool) (string, error) {
	tok, err := auth.PerformPKCEFlow(ctx, auth.PKCEFlowConfig{
		AuthURL:      authURL,
		TokenURL:     tokenURL,
		Issuer:       issuer,
		ClientID:     clientID,
		Scopes:       scopes,
		Audience:     audience,
		Resource:     resource,
		Timeout:      timeout,
		Proxy:        proxy,
		SkipTLS:      skipTLS,
		RedirectPort: redirectPort,
		OpenBrowser:  openBrowser,
		Logger: func(format string, args ...interface{}) {
			fmt.Fprintln(os.Stderr, report.EscapeTerminal(fmt.Sprintf(format, args...)))
		},
	})
	if err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// printDryRunPlan writes the redacted request plan grouped by rule.
func printDryRunPlan(out io.Writer, target string, rec *attackpkg.Recorder, redactor outputRedactor) {
	reqs := rec.Requests()
	fmt.Fprintf(out, "\nDry run: nothing was sent. Planned requests against %s (%d recorded, see the notes below):\n\n",
		report.EscapeTerminal(redactor.url(target)), len(reqs))

	candidates := endpointCandidateProbes(reqs)

	hosts := map[string]bool{}
	rulesSeen := map[string]bool{}
	marked := 0
	lastRule := "\x00" // sentinel so the first rule (even "") prints a header
	for i, r := range reqs {
		if r.RuleID != lastRule {
			fmt.Fprintf(out, "[%s]\n", report.EscapeTerminal(dryRunRuleLabel(r.RuleID)))
			lastRule = r.RuleID
		}
		rulesSeen[r.RuleID] = true
		suffix := ""
		if candidates[i] {
			suffix = "   [fallback endpoint]"
			marked++
		}
		fmt.Fprintf(out, "  %s %s%s\n", report.EscapeTerminal(r.Method), report.EscapeTerminal(redactor.text(r.URL)), suffix)
		if u, err := url.Parse(r.URL); err == nil && u.Host != "" {
			hosts[u.Host] = true
		}
		for _, k := range significantHeaderKeys(r.Headers) {
			fmt.Fprintf(out, "      %s: %s\n", report.EscapeTerminal(k), report.EscapeTerminal(redactor.text(r.Headers[k])))
		}
		if r.Body != "" {
			fmt.Fprintf(out, "      body: %s\n", report.EscapeTerminal(redactor.text(oneLine(r.Body, 300))))
		}
	}

	fmt.Fprintf(out, "\n%d request(s) recorded across %d rule(s) to %d host(s). Nothing was sent.\n",
		len(reqs), len(rulesSeen), len(hosts))
	fmt.Fprintln(out, "The host list above is exact. The counts are not, in both directions:")
	if marked > 0 {
		fmt.Fprintf(out, "  - %d marked [fallback endpoint]: a repeat of an earlier probe at another path.\n", marked)
		fmt.Fprintln(out, "    A real scan stops at the first path that answers, so most of these are not sent.")
	}
	fmt.Fprintln(out, "  - Requests built from live responses (chained follow-ups, acquired tokens, OOB")
	fmt.Fprintln(out, "    callbacks) cannot be expanded here, so a real scan sends more than this.")
}

// endpointCandidateProbes marks every repeated endpoint probe after the first.
func endpointCandidateProbes(reqs []attackpkg.RecordedRequest) map[int]bool {
	type probeKey struct{ rule, method, body string }
	keyFor := func(r attackpkg.RecordedRequest) probeKey {
		body := r.BodyDigest
		if body == "" {
			body = r.Body
		}
		return probeKey{r.RuleID, r.Method, body}
	}
	urlsFor := map[probeKey]map[string]bool{}
	for _, r := range reqs {
		k := keyFor(r)
		if urlsFor[k] == nil {
			urlsFor[k] = map[string]bool{}
		}
		urlsFor[k][r.URL] = true
	}

	marked := map[int]bool{}
	firstURL := map[probeKey]string{}
	for i, r := range reqs {
		k := keyFor(r)
		if len(urlsFor[k]) < 2 {
			continue // a single URL is not a walk
		}
		if _, seen := firstURL[k]; !seen {
			firstURL[k] = r.URL
			continue // the first attempt is the one that is actually sent
		}
		marked[i] = r.URL != firstURL[k]
	}
	return marked
}

// dryRunRuleLabel labels a recorded request's rule, naming the pre-rule setup
// phase for requests captured before any rule was active.
func dryRunRuleLabel(id string) string {
	if id == "" {
		return "setup"
	}
	return id
}

// significantHeaderKeys returns the request headers worth showing in a dry-run
// plan, sorted. Constant headers (User-Agent, Accept) are omitted as noise.
func significantHeaderKeys(h map[string]string) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		if k == "User-Agent" || k == "Accept" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// oneLine collapses whitespace runs and truncates s for single-line display.
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	// Back the cut to a rune boundary so a multi-byte character is never split.
	// Dry-run plan bodies are display text that may carry non-ASCII content.
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// buildScanJSON creates the JSON representation of scan results.
func buildScanJSON(input scanJSONInput) (map[string]any, error) {
	type jsonChainStep struct {
		Hop       int    `json:"hop"`
		Principal string `json:"principal,omitempty"`
		Action    string `json:"action"`
		Outcome   string `json:"outcome"`
	}
	type jsonFinding struct {
		RuleID      string          `json:"rule_id"`
		RuleName    string          `json:"rule_name"`
		Severity    string          `json:"severity"`
		Confidence  string          `json:"confidence"`
		Title       string          `json:"title"`
		Description string          `json:"description"`
		Evidence    string          `json:"evidence,omitempty"`
		Remediation string          `json:"remediation,omitempty"`
		TargetURL   string          `json:"target_url"`
		Chain       []jsonChainStep `json:"chain,omitempty"`
		Related     []jsonFinding   `json:"related_findings,omitempty"`
	}
	var toJSONFinding func(attackpkg.Finding) jsonFinding
	toJSONFinding = func(f attackpkg.Finding) jsonFinding {
		jf := jsonFinding{
			RuleID:      f.RuleID,
			RuleName:    f.RuleName,
			Severity:    severity.CanonicalOrRaw(f.Severity),
			Confidence:  string(f.EffectiveConfidence()),
			Title:       f.Title,
			Description: f.Description,
			Evidence:    f.Evidence,
			Remediation: f.Remediation,
			TargetURL:   f.TargetURL,
		}
		for _, step := range f.Chain {
			jf.Chain = append(jf.Chain, jsonChainStep{
				Hop: step.Hop, Principal: step.Principal, Action: step.Action, Outcome: step.Outcome,
			})
		}
		for _, related := range f.Related {
			jf.Related = append(jf.Related, toJSONFinding(related))
		}
		return jf
	}

	findings := make([]jsonFinding, 0)
	skipped := make([]map[string]string, 0)
	ruleErrors := make([]map[string]string, 0)

	for _, r := range input.Reported {
		for _, f := range r.Findings {
			findings = append(findings, toJSONFinding(f))
		}
		if r.Skipped {
			skipped = append(skipped, map[string]string{
				"rule_id": r.Rule.ID,
				"reason":  r.SkipMsg,
			})
		}
		if r.Err != nil {
			ruleErrors = append(ruleErrors, map[string]string{
				"rule_id": r.Rule.ID,
				"error":   r.Err.Error(),
			})
		}
	}

	digest, err := ruleCatalogSHA256(input.Loaded)
	if err != nil {
		return nil, err
	}
	source := "builtin"
	if input.Supplemental {
		source = "builtin+supplemental"
	}
	return map[string]any{
		"schema_version": scanJSONSchemaVersion,
		"scanner": scanJSONScanner{
			Name: "batesian", Version: attackpkg.Version, Commit: buildCommit, BuildDate: buildDate,
		},
		"ruleset": scanJSONRuleset{
			Source: source, Loaded: len(input.Loaded), Selected: len(input.Outcomes), SHA256: digest,
		},
		"target":                input.Target,
		"findings":              findings,
		"rule_outcomes":         input.Outcomes,
		"skipped":               skipped,
		"errors":                ruleErrors,
		"summary":               buildSummary(input.Reported),
		"scan_budget_exhausted": engine.ScanBudgetExhausted(input.Reported),
	}, nil
}

// buildSummary uses an unknown bucket so severity totals remain complete.
func buildSummary(results []engine.RunResult) map[string]int {
	total := engine.TotalFindings(results)
	bySev := engine.FindingsBySeverity(results)
	summary := map[string]int{
		"total":    total,
		"critical": len(bySev["critical"]),
		"high":     len(bySev["high"]),
		"medium":   len(bySev["medium"]),
		"low":      len(bySev["low"]),
		"info":     len(bySev["info"]),
	}
	known := 0
	for _, k := range []string{"critical", "high", "medium", "low", "info"} {
		known += summary[k]
	}
	if unknown := total - known; unknown > 0 {
		summary["unknown"] = unknown
	}
	return summary
}
