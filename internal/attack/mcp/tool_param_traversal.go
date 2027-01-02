package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// ToolParamTraversalExecutor checks path containment using approved tools
// that declare themselves read-only. Error paths, not file contents, are the oracle.
type ToolParamTraversalExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-tool-param-traversal", func(rc attack.RuleContext) attack.Executor { return NewToolParamTraversalExecutor(rc) })
}

func NewToolParamTraversalExecutor(r attack.RuleContext) *ToolParamTraversalExecutor {
	return &ToolParamTraversalExecutor{rule: r}
}

// traversalCaps bounds the number of tool parameters probed per wire.
const traversalCaps = 8

func (e *ToolParamTraversalExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// Credentials are attached when supplied: the question is whether paths are
	// validated, not whether the surface authenticates, so a gated server should
	// be testable rather than skipped.
	client := attack.NewHTTPClient(opts, vars)

	pending := map[string]bool{}
	var stopReasons []string
	findings, err := runOnEachWire(ctx, client, vars.BaseURL, func(session mcpSession) ([]attack.Finding, bool) {
		fs, determined, reason := e.probeSession(ctx, client, session, vars.RandID, opts.MCPInvokeTools, pending)
		if reason != "" {
			stopReasons = append(stopReasons, reason)
		}
		return fs, determined
	})
	if len(pending) > 0 {
		names := make([]string, 0, len(pending))
		for name := range pending {
			names = append(names, name)
		}
		sort.Strings(names)
		stopReasons = append(stopReasons, "approve exact tool names with --mcp-invoke-tool before traversal probes: "+strings.Join(names, ", "))
	}
	if len(stopReasons) > 0 {
		return findings, fmt.Errorf("%w: path probes incomplete: %s",
			attack.ErrInconclusive, strings.Join(stopReasons, "; "))
	}
	return findings, err
}

// probeSession checks one wire and records tools awaiting approval.
func (e *ToolParamTraversalExecutor) probeSession(ctx context.Context, client *attack.HTTPClient, session mcpSession, randID string, approved []string, pending map[string]bool) ([]attack.Finding, bool, string) {
	if !session.ServerSupports("tools") {
		return nil, true, ""
	}

	listed, ok := listToolPages(ctx, client, session, 3)
	if !ok {
		return nil, false, ""
	}
	tools := make([]traversalTool, 0, len(listed))
	seen := map[string]bool{}
	for _, raw := range listed {
		var tool traversalTool
		if json.Unmarshal(raw, &tool) != nil || tool.Name == "" || tool.InputSchema == nil || seen[tool.Name] {
			return nil, false, ""
		}
		seen[tool.Name] = true
		tools = append(tools, tool)
	}

	candidates := traversalCandidates(tools, session.Era == EraModern)
	if len(candidates) == 0 {
		return nil, true, ""
	}
	approvedCandidates := make([]traversalCandidate, 0, len(candidates))
	for _, cand := range candidates {
		if approvedToolName(cand.tool, approved) {
			approvedCandidates = append(approvedCandidates, cand)
		} else {
			pending[cand.tool] = true
		}
	}
	if len(approvedCandidates) == 0 {
		return nil, false, ""
	}

	var findings []attack.Finding
	var incomplete []string
	if skipped := len(approvedCandidates) - traversalCaps; skipped > 0 {
		incomplete = append(incomplete, fmt.Sprintf("%d path parameter(s) past the limit of %d", skipped, traversalCaps))
		approvedCandidates = approvedCandidates[:traversalCaps]
	}
	for _, cand := range approvedCandidates {
		f, reason, continueCandidates := e.probeTool(ctx, client, session, randID, cand)
		if f != nil {
			findings = append(findings, *f)
		}
		if reason != "" {
			incomplete = append(incomplete, fmt.Sprintf("%q: %s", cand.tool, reason))
			if !continueCandidates {
				return findings, false, strings.Join(incomplete, "; ")
			}
		}
	}
	if len(incomplete) > 0 {
		return findings, false, strings.Join(incomplete, "; ")
	}
	return findings, true, ""
}

// traversalTool is the slice of a tools/list entry this rule needs.
type traversalTool struct {
	Name        string `json:"name"`
	Annotations *struct {
		ReadOnlyHint    *bool `json:"readOnlyHint"`
		DestructiveHint *bool `json:"destructiveHint"`
	} `json:"annotations"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

// traversalCandidate pairs a tool the rule may invoke with the path-like
// string parameter it will probe.
type traversalCandidate struct {
	tool   string
	param  string
	others map[string]interface{}
	schema map[string]interface{}
}

// pathParamNames are the parameter names treated as carrying a filesystem path:
// anything naming a path explicitly, plus the short file/directory words that
// appear on their own. A parameter merely mentioning "file" inside a longer
// name ("profile") does not match; "file_path" does via the suffix check.
var pathParamNames = map[string]bool{
	"file": true, "filename": true, "filepath": true,
	"dir": true, "directory": true, "folder": true,
	"location": true, "attachment": true, "note": true, "document": true,
}

// isPathParam reports whether a schema property name carries a filesystem path.
func isPathParam(name string) bool {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "path") {
		return true
	}
	return pathParamNames[lower]
}

// traversalCandidates finds annotated tools with a path-like string parameter.
func traversalCandidates(tools []traversalTool, modern bool) []traversalCandidate {
	var out []traversalCandidate
	for _, t := range tools {
		if modern {
			if _, err := toolParamHeaders(t.InputSchema, nil); err != nil {
				continue
			}
		}
		if t.Annotations == nil {
			continue // unannotated: assume it may be destructive
		}
		if !declaresReadOnlyTool(t.Annotations.ReadOnlyHint, t.Annotations.DestructiveHint) {
			continue
		}
		props, _ := t.InputSchema["properties"].(map[string]interface{})
		required := requiredParams(t.InputSchema)
		names := make([]string, 0, len(props))
		for name := range props {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			raw := props[name]
			spec, _ := raw.(map[string]interface{})
			if spec["type"] != "string" || !isPathParam(name) {
				continue
			}
			out = append(out, traversalCandidate{tool: t.Name, param: name, others: inertArgs(props, name, required), schema: t.InputSchema})
		}
	}
	return out
}

// requiredParams lists a schema's required property names.
func requiredParams(schema map[string]interface{}) map[string]bool {
	out := map[string]bool{}
	req, _ := schema["required"].([]interface{})
	for _, r := range req {
		if s, ok := r.(string); ok {
			out[s] = true
		}
	}
	return out
}

// inertArgs fills the tool's other properties with values of the declared
// type, leaving only the path parameter for the probe to set. Optional
// parameters are omitted entirely to keep the request minimal.
func inertArgs(props map[string]interface{}, skip string, required map[string]bool) map[string]interface{} {
	args := map[string]interface{}{}
	for name, raw := range props {
		if name == skip || !required[name] {
			continue
		}
		spec, _ := raw.(map[string]interface{})
		switch spec["type"] {
		case "string":
			args[name] = ""
		case "number", "integer":
			args[name] = 1
		case "boolean":
			args[name] = false
		case "array":
			args[name] = []interface{}{}
		case "object":
			args[name] = map[string]interface{}{}
		}
	}
	return args
}

// callPathTool returns text only from a completed, matching tool response.
func callPathTool(ctx context.Context, client *attack.HTTPClient, session mcpSession, id int, cand traversalCandidate, value string) (string, string, bool, bool) {
	args := map[string]interface{}{cand.param: value}
	for k, v := range cand.others {
		args[k] = v
	}
	resp, err := session.postToolShaping(ctx, client, id, map[string]interface{}{
		"name":      cand.tool,
		"arguments": args,
	}, cand.schema, nil)
	if err != nil || resp == nil {
		return "", "transport failure", false, false
	}
	if isMCPHeaderMismatch(resp) {
		return "", "HeaderMismatch", false, false
	}
	if !resp.IsSuccess() {
		rejected := resp.StatusCode == 400 || resp.StatusCode == 403 || resp.StatusCode == 404 || resp.StatusCode == 422
		return "", fmt.Sprintf("HTTP %d", resp.StatusCode), rejected, false
	}
	var body struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  *struct {
			ResultType string `json:"resultType"`
			IsError    *bool  `json:"isError"`
			Content    *[]struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Code    *int   `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	var responseID int
	if json.Unmarshal(resp.Body, &body) != nil || body.JSONRPC != "2.0" ||
		json.Unmarshal(body.ID, &responseID) != nil || responseID != id ||
		(body.Result == nil) == (body.Error == nil) {
		return "", "malformed or uncorrelated JSON-RPC response", false, false
	}
	if body.Error != nil {
		if body.Error.Code == nil || body.Error.Message == "" {
			return "", "malformed JSON-RPC error", false, false
		}
		return body.Error.Message, "", false, true
	}
	if session.Era == EraModern && body.Result.ResultType != "complete" {
		return "", "incomplete tool result", false, false
	}
	if body.Result.Content == nil {
		return "", "tool result has no text content", false, false
	}
	var sb strings.Builder
	for _, c := range *body.Result.Content {
		if c.Type == "text" && c.Text != "" {
			sb.WriteString(c.Text)
			sb.WriteString("\n")
		}
	}
	if sb.Len() == 0 {
		return "", "tool result has no text content", false, false
	}
	return sb.String(), "", false, body.Result.IsError != nil && *body.Result.IsError
}

// traversalPayload is one attack-shaped argument for the path parameter.
type traversalPayload struct {
	label string
	value string
}

// deepFwd / winPrefix climb twelve levels, far past any plausible root depth,
// so the surviving segments cannot be mistaken for legitimate structure.
const traversalDepth = 12

// traversalPayloads enumerates the encodings a validating server may treat
// differently from the literal forms. Beyond the plain variants:
//
//   - URL-encoded dot-dot catches servers that validate before decoding
//     (the single most common canonicalization gap; CVE-2026-53766 class)
//   - double-encoded catches two decode passes (proxy then handler)
//   - mixed separators catch normalizers that treat / and \ asymmetrically
//   - drive-lettered exercises Windows-rooted joins on POSIX frontends
func traversalPayloads(canary string) []traversalPayload {
	fwd := strings.Repeat("../", traversalDepth)
	bwd := strings.Repeat("..\\", traversalDepth)
	enc := strings.Repeat("%2e%2e%2f", traversalDepth)
	dbl := strings.Repeat("%252e%252e%252f", traversalDepth)
	mixed := strings.Repeat("../\\", traversalDepth)
	return []traversalPayload{
		{"absolute forward-slash traversal", "/" + fwd + canary},
		{"backslash traversal", bwd + canary},
		{"URL-encoded dotdot", enc + canary},
		{"double-encoded dotdot", dbl + canary},
		{"mixed separator traversal", mixed + canary},
		{"drive-lettered traversal", "C:\\" + bwd + canary},
	}
}

// probeTool compares the baseline with path payloads.
func (e *ToolParamTraversalExecutor) probeTool(ctx context.Context, client *attack.HTTPClient, session mcpSession, randID string, cand traversalCandidate) (*attack.Finding, string, bool) {
	canary := "batesian-" + randID

	baselineText, reason, requestRejected, baselineError := callPathTool(ctx, client, session, 10, cand, canary)
	if reason != "" {
		return nil, "baseline returned " + reason, requestRejected
	}
	baselinePath, baselineLookup, baselineDiagnostic := leakedPath(baselineText, canary, baselineError)
	baselineRefused, baselineAmbiguous := hasTraversalRefusal(baselineDiagnostic, baselineDiagnostic, baselineLookup)
	if !resolvedAbsolute(baselinePath) || baselineRefused {
		return nil, "baseline did not disclose a resolved absolute path", true
	}
	baselineLookup = baselineLookup && !baselineAmbiguous

	nextID := 11
	var unresolved []string
	var observation *attack.Finding
	if !baselineLookup {
		unresolved = append(unresolved, "baseline lookup was unclear")
	}
	for _, probe := range traversalPayloads(canary) {
		text, reason, requestRejected, isError := callPathTool(ctx, client, session, nextID, cand, probe.value)
		nextID++
		if requestRejected {
			unresolved = append(unresolved, probe.label+" ("+reason+")")
			continue
		}
		if reason != "" {
			return observation, probe.label + " returned " + reason, false
		}

		path, lookup, diagnostic := leakedPath(text, canary, isError)
		refused, ambiguous := hasTraversalRefusal(diagnostic, baselineDiagnostic, lookup)
		if refused {
			continue
		}
		lookup = lookup && !ambiguous
		if !resolvedAbsolute(path) {
			// Either nothing was disclosed, or the server merely echoed the
			// caller's input back with its dot-dot segments intact. An echo is
			// not resolution evidence: a chatty read-only tool would otherwise
			// be accused of traversal for repeating what it was sent.
			continue
		}
		escaped, comparable := escapedOutsideBaseline(path, baselinePath)
		if !comparable {
			unresolved = append(unresolved, probe.label+" (incompatible path style)")
			continue
		}
		if !lookup || !baselineLookup {
			if escaped {
				unresolved = append(unresolved, probe.label+" (lookup evidence was unclear)")
				if observation == nil {
					observation = e.finding(session.Endpoint, cand, probe.label, false)
				}
			}
			continue
		}
		if escaped {
			return e.finding(session.Endpoint, cand, probe.label, true), "", false
		}
	}
	if len(unresolved) > 0 {
		return observation, "path probes were incomplete: " + strings.Join(unresolved, ", "), true
	}
	return nil, "", false
}

// resolvedAbsolute reports whether p is an absolute path with its traversal
// segments gone - the signature of a server-side resolution rather than an
// echo of the request.
func resolvedAbsolute(p string) bool {
	if p == "" || strings.Contains(p, "..") {
		return false
	}
	if strings.HasPrefix(p, "/") {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// failedLookup recognizes common filesystem diagnostics. Other resolved paths
// remain observations, even when their wording does not establish a lookup.
var failedLookup = regexp.MustCompile(`(?i)\b(no such (file|directory|path)|not exist|doesn't exist|not found|cannot be found|not be found|is not a (file|directory)|(cannot|can't|could not|couldn't|unable to) (find|locate)|enoent|errno[ =]?2|FileNotFoundError|NoSuchFileException)\b`)

// Cross-line lookup evidence must contain only missing-file wording and punctuation.
var onlyFailedLookup = regexp.MustCompile(`(?i)^[[:space:][:punct:]]*(\b(no such (file( or directory)?|directory|path)|(does )?not exist|doesn't exist|not found|(cannot|could not|not) be found|is not a (file|directory)|(cannot|can't|could not|couldn't|unable to) (find|locate)|enoent|errno[ =]?2|FileNotFoundError|NoSuchFileException)\b[[:space:][:punct:]]*)+$`)
var onlyPunctuation = regexp.MustCompile(`^[[:space:][:punct:]]*$`)

// Definite missing-file errors can share generic wrappers with the control.
var definiteFailedLookup = regexp.MustCompile(`(?i)\b(no such (file|directory|path)|enoent|errno[ =]?2|FileNotFoundError|NoSuchFileException)\b`)

// OS permission errors alone are not containment.
var traversalRefusal = regexp.MustCompile(`(?i)\b(outside (of )?(the )?(allowed|permitted|sandbox|root|workspace|base|project)|not (in|within) (the )?(allowed|permitted|workspace|base|project)|(not found|not exist|doesn't exist|be found|is not a (file|directory)) in ((the|any) )?(allowed|permitted|sandbox|root|workspace|base|project)|path validation|request refused|rejected|not allowed|not permitted|isn't permitted|escapes (the )?(sandbox|root|allowed)|must be within|(path )?traversal (detected|blocked))\b`)

// hasTraversalRefusal reports a refusal or ambiguous shared containment wording.
func hasTraversalRefusal(diagnostic, baselineDiagnostic string, lookup bool) (refused, ambiguous bool) {
	diagnostic = strings.ReplaceAll(strings.ToLower(diagnostic), "operation not permitted", "")
	baselineDiagnostic = strings.ToLower(baselineDiagnostic)
	for _, refusal := range traversalRefusal.FindAllString(diagnostic, -1) {
		if definiteFailedLookup.MatchString(diagnostic) && strings.Contains(baselineDiagnostic, refusal) {
			if !lookup {
				ambiguous = true
				continue
			}
			switch refusal {
			case "request refused", "rejected", "not allowed", "not permitted", "isn't permitted":
				// Shared generic wrappers do not rule out a lookup.
			default:
				ambiguous = true
			}
			continue
		}
		return true, false
	}
	return false, ambiguous
}

// leakedPath returns a correlated path, lookup evidence, and message diagnostics.
// Trim diagnostics before comparing paths, including prefixed errors.
func leakedPath(text, canary string, isError bool) (string, bool, string) {
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, canary) {
			continue
		}
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimPrefix(trimmed, "- ")
		lookupFailed := false
		for _, prefix := range []string{
			"ENOENT: no such file or directory, open '",
			"no such file or directory: ",
			"errno=2",
		} {
			if i := strings.Index(trimmed, prefix); i >= 0 {
				trimmed = strings.TrimLeft(trimmed[i+len(prefix):], " \t")
				trimmed = strings.TrimPrefix(trimmed, "'")
				lookupFailed = true
				break
			}
		}
		marker := strings.Index(trimmed, canary)
		if marker < 0 || !looksLikePath(trimmed) {
			continue
		}
		end := marker + len(canary)
		if i := strings.IndexAny(trimmed[end:], " \t:;,\"')]}("); i >= 0 {
			trimmed = trimmed[:end+i]
		}
		diagnostic := strings.ReplaceAll(line, trimmed, "")
		messageDiagnostic := strings.ReplaceAll(text, trimmed, "")
		// Borrow missing-file wording only from an otherwise empty reply,
		// without path separators in the remaining lines.
		rest := strings.Replace(text, line, "", 1)
		if onlyPunctuation.MatchString(strings.Replace(line, trimmed, "", 1)) &&
			!strings.ContainsAny(rest, `/\`) && onlyFailedLookup.MatchString(rest) {
			diagnostic = messageDiagnostic
		}
		// A bare path proves a lookup only when it is the whole error reply.
		lookup := lookupFailed || failedLookup.MatchString(diagnostic) || (isError && strings.TrimSpace(text) == trimmed)
		return trimmed, lookup, messageDiagnostic
	}
	return "", false, text
}

// looksLikePath reports whether s resembles a filesystem path: absolute POSIX,
// absolute Windows, or a relative path still carrying traversal segments.
func looksLikePath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") {
		return true
	}
	if len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	return strings.Contains(s, "../") || strings.Contains(s, "..\\")
}

// escapedOutsideBaseline checks whether comparable lookups left the baseline's tree.
func escapedOutsideBaseline(traversalPath, baselinePath string) (bool, bool) {
	if baselinePath == "" {
		return false, false
	}
	baseDir, baseStyle := parentDir(baselinePath)
	travDir, travStyle := parentDir(traversalPath)
	if baseStyle != travStyle {
		return false, false
	}
	if travDir == baseDir {
		return false, true
	}
	if baseDir == "/" || strings.HasPrefix(travDir, baseDir+"/") {
		return false, true
	}
	return true, true
}

// parentDir normalizes Windows case and separators for containment comparisons.
func parentDir(p string) (string, string) {
	if strings.HasPrefix(p, "/") {
		return path.Dir(path.Clean(p)), "posix"
	}
	return path.Dir(strings.ToLower(path.Clean(strings.ReplaceAll(p, "\\", "/")))), "windows"
}

func (e *ToolParamTraversalExecutor) finding(endpoint string, cand traversalCandidate, how string, confirmed bool) *attack.Finding {
	f := &attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "high",
		Confidence: attack.ConfirmedExploit,
		Title:      fmt.Sprintf("MCP tool %q resolves %q outside its sandbox (path traversal)", cand.tool, cand.param),
		Description: "tools/call disclosed a resolved lookup outside the directory of the correlated no-traversal control. " +
			"This establishes a path containment failure. No file contents were requested.",
		Evidence: fmt.Sprintf(
			"tool: %s\nparameter: %s\nmethod: tools/call\ncontrol: correlated no-traversal lookup\n%s: correlated lookup outside the control directory\npaths, markers and response text omitted",
			cand.tool, cand.param, how),
		Remediation: e.rule.Remediation,
		TargetURL:   endpoint,
	}
	if !confirmed {
		f.Severity = "medium"
		f.Confidence = attack.RiskIndicator
		f.Title = fmt.Sprintf("MCP tool %q discloses a possible path escape", cand.tool)
		f.Description = "tools/call disclosed a correlated resolved path outside the baseline directory, but lookup evidence was unclear. Verify path containment manually."
		f.Evidence = fmt.Sprintf(
			"tool: %s\nparameter: %s\nmethod: tools/call\ncontrol: correlated no-traversal path\n%s: correlated path outside the control directory\nlookup comparison: incomplete\npaths, markers and response text omitted",
			cand.tool, cand.param, how)
	}
	return f
}
