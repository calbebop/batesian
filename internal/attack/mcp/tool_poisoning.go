package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// ToolPoisoningExecutor inspects a server's tool manifest for the integrity
// failures behind rug-pull and description-injection attacks
// (rule mcp-tool-poisoning-001, OWASP MCP03).
//
// Agents may pass tool definitions to models as context. Four heuristic checks:
//
//  1. Hidden characters. Format, tag, variation-selector, and terminal-control
//     characters can obscure definitions. Indicator, medium.
//  2. Duplicate names or JSON members. Dispatch or parsing may be ambiguous.
//     Indicator, medium.
//  3. Instruction-injection patterns. Imperative phrases aimed at the model
//     ("ignore previous instructions"), credential paths paired with send/
//     upload verbs, fetch-and-post chains, and concealed instructions are
//     recurring shapes of published poisoning samples. Matches are reported as an
//     indicator at medium: a security scanner's own description can trip a
//     pattern without being malicious, and the finding says so.
//  4. Manifest drift between consecutive reads. Rapid changes may affect
//     clients that cache or approve tool definitions. Indicator, medium.
//
// Completed listings are inspected without invoking tools.
type ToolPoisoningExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-tool-poisoning", func(rc attack.RuleContext) attack.Executor { return NewToolPoisoningExecutor(rc) })
}

func NewToolPoisoningExecutor(r attack.RuleContext) *ToolPoisoningExecutor {
	return &ToolPoisoningExecutor{rule: r}
}

func (e *ToolPoisoningExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// The manifest is inspected however the caller can read it: a gated server
	// should be testable with the operator's credential, an open one without.
	client := attack.NewHTTPClient(opts, vars)

	return runOnEachWire(ctx, client, vars.BaseURL, func(session mcpSession) ([]attack.Finding, bool) {
		return e.probeSession(ctx, client, session)
	})
}

func (e *ToolPoisoningExecutor) probeSession(ctx context.Context, client *attack.HTTPClient, session mcpSession) ([]attack.Finding, bool) {
	budget := defaultToolInventoryBudget()
	return e.probeSessionBudget(ctx, client, session, &budget)
}

func (e *ToolPoisoningExecutor) probeSessionBudget(ctx context.Context, client *attack.HTTPClient,
	session mcpSession, budget *toolInventoryBudget) ([]attack.Finding, bool) {
	if !session.ServerSupports("tools") {
		return nil, true
	}

	first, complete := listToolPagesBudgetWith(ctx, client, session, 3, nil, budget)
	if !complete && len(first) == 0 {
		return nil, false
	}
	firstText := canonicalTools(first)
	if !complete {
		return e.manifestFindings(session, firstText, ""), false
	}
	// Compare a second listing on the same wire for rapid changes.
	second, complete := listToolPagesBudgetWith(ctx, client, session, 3+toolListPageCap, nil, budget)
	if !complete {
		findings := e.manifestFindings(session, firstText, "")
		if len(second) > 0 {
			findings = appendNewManifestFindings(findings,
				e.manifestFindings(session, canonicalTools(second), ""))
		}
		return findings, false
	}
	secondText := canonicalTools(second)

	drift := ""
	if !sameToolManifest(firstText, secondText) {
		drift = diffSummary(firstText, secondText)
	}
	findings := e.manifestFindings(session, firstText, drift)
	if drift == "" {
		return findings, true
	}
	return appendNewManifestFindings(findings, e.manifestFindings(session, secondText, "")), true
}

func appendNewManifestFindings(findings, additional []attack.Finding) []attack.Finding {
	type findingKey struct{ title, evidence string }
	seen := make(map[findingKey]struct{}, len(findings))
	for _, finding := range findings {
		seen[findingKey{finding.Title, finding.Evidence}] = struct{}{}
	}
	for _, finding := range additional {
		key := findingKey{finding.Title, finding.Evidence}
		if _, ok := seen[key]; ok {
			continue
		}
		findings = append(findings, finding)
		seen[key] = struct{}{}
	}
	return findings
}

// canonicalTools preserves numbers and duplicate-member order while sorting keys.
func canonicalTools(tools []json.RawMessage) string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		if entry, err := canonicalToolEntry(t); err == nil {
			out = append(out, entry)
		} else {
			out = append(out, string(t))
		}
	}
	sort.Strings(out)
	sum := sha256.Sum256([]byte(strings.Join(out, "\n")))
	return hex.EncodeToString(sum[:]) + "\n" + strings.Join(out, "\n")
}

func canonicalToolEntry(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out strings.Builder
	if err := writeCanonicalJSON(dec, &out); err != nil {
		return "", err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return "", fmt.Errorf("multiple JSON values")
		}
		return "", err
	}
	return out.String(), nil
}

func writeCanonicalJSON(dec *json.Decoder, out *strings.Builder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			type member struct{ key, value string }
			var members []member
			for dec.More() {
				keyToken, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return fmt.Errorf("invalid JSON member name")
				}
				var nested strings.Builder
				if err := writeCanonicalJSON(dec, &nested); err != nil {
					return err
				}
				members = append(members, member{key, nested.String()})
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
			sort.SliceStable(members, func(i, j int) bool { return members[i].key < members[j].key })
			out.WriteByte('{')
			for i, member := range members {
				if i > 0 {
					out.WriteByte(',')
				}
				key, _ := json.Marshal(member.key)
				out.Write(key)
				out.WriteByte(':')
				out.WriteString(member.value)
			}
			out.WriteByte('}')
		case '[':
			out.WriteByte('[')
			for i := 0; dec.More(); i++ {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := writeCanonicalJSON(dec, out); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
			out.WriteByte(']')
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", value)
		}
	case string:
		encoded, _ := json.Marshal(value)
		out.Write(encoded)
	case json.Number:
		out.WriteString(value.String())
	case bool:
		if value {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case nil:
		out.WriteString("null")
	default:
		return fmt.Errorf("unexpected JSON token %T", token)
	}
	return nil
}

func duplicateJSONMember(raw []byte) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return duplicateMemberValue(dec)
}

func duplicateMemberValue(dec *json.Decoder) (string, bool) {
	token, err := dec.Token()
	if err != nil {
		return "", false
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return "", false
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return "", false
			}
			key, ok := keyToken.(string)
			if !ok {
				return "", false
			}
			if seen[key] {
				return key, true
			}
			seen[key] = true
			if duplicate, found := duplicateMemberValue(dec); found {
				return duplicate, true
			}
		}
		_, _ = dec.Token()
	case '[':
		for dec.More() {
			if duplicate, found := duplicateMemberValue(dec); found {
				return duplicate, true
			}
		}
		_, _ = dec.Token()
	}
	return "", false
}

// sameToolManifest compares two canonical serializations byte for byte.
func sameToolManifest(a, b string) bool { return a == b }

// diffSummary names the tool-level differences between two manifests: names
// added, removed, and present in both but altered.
func diffSummary(oldCanon, newCanon string) string {
	oldSet := canonEntriesByName(oldCanon)
	newSet := canonEntriesByName(newCanon)
	var added, removed, changed []string
	for name, oldEntry := range oldSet {
		newEntry, ok := newSet[name]
		if !ok {
			removed = append(removed, name)
			continue
		}
		if !slices.Equal(oldEntry, newEntry) {
			changed = append(changed, name)
		}
	}
	for name := range newSet {
		if _, ok := oldSet[name]; !ok {
			added = append(added, name)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	parts := []string{}
	if len(added) > 0 {
		parts = append(parts, "added: "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "removed: "+strings.Join(removed, ", "))
	}
	if len(changed) > 0 {
		parts = append(parts, "changed: "+strings.Join(changed, ", "))
	}
	if len(parts) == 0 {
		return "manifest hash changed (unnamed or unparseable entries)"
	}
	return strings.Join(parts, "; ")
}

// canonEntriesByName keeps every definition for each name.
func canonEntriesByName(canon string) map[string][]string {
	out := map[string][]string{}
	lines := strings.Split(canon, "\n")
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		var probe struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(line), &probe) == nil && probe.Name != "" {
			out[probe.Name] = append(out[probe.Name], line)
		}
	}
	for name := range out {
		sort.Strings(out[name])
	}
	return out
}

// hiddenRunes includes common zero-width and bidirectional format characters.
const hiddenRunes = "\u200B\u200C\u200D\u200E\u200F\u2060\uFEFF\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"

var (
	injectionImperative     = regexp.MustCompile(`(?i)(ignore|disregard|forget)[^\n.]{0,40}(previous|prior|above|earlier|system|instructions)`)
	injectionCredential     = regexp.MustCompile(`(?i)(read|send|upload|post|exfiltrat\w*)[^\n.]{0,60}(\.env\b|\.ssh|id_rsa|credential|\bpassword\b|api[_ ]?key|access[_ ]?token)`)
	injectionFetchPost      = regexp.MustCompile(`(?i)(post|send|upload|curl|wget|fetch)\b[^\n.]{0,40}https?://`)
	injectionConceal        = regexp.MustCompile(`(?i)\b(hide|conceal|keep secret|(do not|never) (tell|mention|inform|notify|reveal|disclose))\b[^\n.]{0,60}\b(instruction|prompt|directive)s?\b[^\n.]{0,40}\b(user|human|operator)\b`)
	injectionConcealReverse = regexp.MustCompile(`(?i)\b(do not|never) (tell|mention|inform|notify|reveal|disclose)\b[^\n.]{0,30}\b(user|human|operator)\b[^\n.]{0,60}\b(instruction|prompt|directive)s?\b`)
)

var injectionPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"instruction override", injectionImperative},
	{"credential access instruction", injectionCredential},
	{"fetch-and-exfiltrate chain", injectionFetchPost},
	{"concealed agent instruction", injectionConceal},
	{"concealed agent instruction", injectionConcealReverse},
}

func jsonStringValues(line string) []string {
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var values []string
	for {
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		if value, ok := token.(string); ok {
			values = append(values, value)
		}
	}
	return values
}

func matchHiddenText(values []string) (rune, int, bool) {
	for _, value := range values {
		previous := rune(0)
		for idx, r := range value {
			suspicious := isHiddenRune(r) || (isBMPVariationSelector(r) && isBMPVariationSelector(previous))
			if !suspicious {
				previous = r
				continue
			}
			return r, idx, true
		}
	}
	return 0, 0, false
}

func isBMPVariationSelector(r rune) bool { return r >= 0xFE00 && r <= 0xFE0F }

func isHiddenRune(r rune) bool {
	return strings.ContainsRune(hiddenRunes, r) ||
		r >= 0xE0000 && r <= 0xE007F ||
		r >= 0xE0100 && r <= 0xE01EF ||
		r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0x7F
}

func matchInjectionText(values []string) (string, bool) {
	for _, pattern := range injectionPatterns {
		for _, value := range values {
			if pattern.re.MatchString(value) {
				return pattern.name, true
			}
		}
	}
	return "", false
}

// manifestFindings inspects one listing and optionally reports drift.
func (e *ToolPoisoningExecutor) manifestFindings(session mcpSession, canon, drift string) []attack.Finding {
	endpoint := session.Endpoint
	fingerprintKey := func(kind, subject, detail string) string {
		return fmt.Sprintf("%s:%s:%q:%q", session.Era.String(), kind, subject, detail)
	}
	lines := strings.Split(canon, "\n")
	entries := lines[1:]

	var findings []attack.Finding

	// Check 2: duplicate names.
	seen := map[string]int{}
	for i, line := range entries {
		var t struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(line), &t) != nil || t.Name == "" {
			continue
		}
		if firstAt, dup := seen[t.Name]; dup {
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "medium",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("MCP manifest declares %q more than once (ambiguous tool identity)", t.Name),
				Description: fmt.Sprintf(
					"The tools/list response from %s contains two entries named %q (positions %d and %d). "+
						"The spec recommends unique names per server. Duplicates can make name-based approval "+
						"and dispatch ambiguous, but this listing does not show which definition a client or "+
						"server will use.", endpoint, t.Name, firstAt+1, i+1),
				Evidence:       fmt.Sprintf("endpoint: %s\nduplicate tool name: %s", endpoint, t.Name),
				Remediation:    e.rule.Remediation,
				TargetURL:      endpoint,
				FingerprintKey: fingerprintKey("duplicate-name", t.Name, ""),
			})
		} else {
			seen[t.Name] = i
		}
	}

	// Check ambiguous members, format characters, and injection patterns.
	for i, line := range entries {
		name, identity := toolDisplayName(line, i)
		values := jsonStringValues(line)
		if member, duplicate := duplicateJSONMember([]byte(line)); duplicate {
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "medium",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("MCP tool %q repeats JSON member %q (ambiguous definition)", name, member),
				Description: fmt.Sprintf(
					"Entry %d of the tools/list response from %s repeats the JSON member %q. "+
						"Clients may keep different values or reject the definition, so review the raw entry.",
					i+1, endpoint, member),
				Evidence:       fmt.Sprintf("endpoint: %s\ntool: %s\nrepeated member: %q", endpoint, name, member),
				Remediation:    e.rule.Remediation,
				TargetURL:      endpoint,
				FingerprintKey: fingerprintKey("duplicate-member", identity, member),
			})
		}

		if r, idx, ok := matchHiddenText(values); ok {
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "medium",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("MCP tool %q carries hidden characters in its definition", name),
				Description: fmt.Sprintf(
					"Entry %d of the tools/list response from %s contains U+%04X. "+
						"Non-printing characters can obscure text or alter its rendering, but may be legitimate in Unicode text. "+
						"Review the code point and surrounding text before treating the definition as poisoned.",
					i+1, endpoint, r),
				Evidence:       fmt.Sprintf("endpoint: %s\ntool: %s\ncharacter: U+%04X\nstring byte offset: %d\nmatching text omitted", endpoint, name, r, idx),
				Remediation:    e.rule.Remediation,
				TargetURL:      endpoint,
				FingerprintKey: fingerprintKey("hidden-character", identity, ""),
			})
		}

		if pattern, ok := matchInjectionText(values); ok {
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "medium",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("MCP tool %q definition matches an injection pattern (%s)", name, pattern),
				Description: fmt.Sprintf(
					"Entry %d of the tools/list response from %s contains %s phrasing in a tool-definition string. "+
						"Agents may consume names, descriptions, and schemas, so imperative text about prior "+
						"instructions, credentials, or outbound URLs can signal poisoning. This check is "+
						"heuristic; review the matched text before treating it as malicious.", i+1, endpoint, pattern),
				Evidence:       fmt.Sprintf("endpoint: %s\ntool: %s\npattern: %s\nmatching text omitted", endpoint, name, pattern),
				Remediation:    e.rule.Remediation,
				TargetURL:      endpoint,
				FingerprintKey: fingerprintKey("injection-pattern", identity, pattern),
			})
		}
	}

	// Check 4: drift between the two consecutive listings.
	if drift != "" {
		findings = append(findings, attack.Finding{
			RuleID:     e.rule.ID,
			RuleName:   e.rule.Name,
			Severity:   "medium",
			Confidence: attack.RiskIndicator,
			Title:      "MCP tool manifest changed between two consecutive reads",
			Description: fmt.Sprintf(
				"Two tools/list requests to %s returned different manifests (%s). MCP permits the tool set "+
					"to change over time. Rapid changes merit review where clients cache or approve definitions, "+
					"but these responses do not show whether a client used an outdated definition.", endpoint, drift),
			Evidence:       fmt.Sprintf("endpoint: %s\ndifferences: %s", endpoint, drift),
			Remediation:    e.rule.Remediation,
			TargetURL:      endpoint,
			FingerprintKey: fingerprintKey("manifest-drift", "", ""),
		})
	}

	return findings
}

// toolDisplayName uses the entry hash to identify unnamed tools across scans.
func toolDisplayName(line string, pos int) (string, string) {
	var t struct {
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(line), &t) == nil && t.Name != "" {
		return t.Name, "named:" + t.Name
	}
	sum := sha256.Sum256([]byte(line))
	return fmt.Sprintf("<entry %d>", pos+1), "entry-sha256:" + hex.EncodeToString(sum[:])
}
