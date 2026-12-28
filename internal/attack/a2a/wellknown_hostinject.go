package a2a

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
	protocola2a "github.com/calbebop/batesian/internal/protocol/a2a"
)

// hostInjectCanary is the value injected into host-related headers.
// It is clearly synthetic to avoid false positives from real allowlists.
const hostInjectCanary = "evil.batesian.invalid"

// WellKnownHostInjectExecutor tests whether the A2A agent card endpoint
// reflects attacker-controlled Host/X-Forwarded-Host values into the
// returned Agent Card JSON (rule a2a-wellknown-hostinject-001).
type WellKnownHostInjectExecutor struct {
	rule attack.RuleContext
}

// NewWellKnownHostInjectExecutor creates an executor for a2a-wellknown-hostinject.
func init() {
	attack.Register("a2a-wellknown-hostinject", func(rc attack.RuleContext) attack.Executor { return NewWellKnownHostInjectExecutor(rc) })
}

func NewWellKnownHostInjectExecutor(r attack.RuleContext) *WellKnownHostInjectExecutor {
	return &WellKnownHostInjectExecutor{rule: r}
}

// headerProbe pairs a header name with the injected value.
type headerProbe struct {
	header string
	value  string
}

func (e *WellKnownHostInjectExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// Host overrides can route the request to another virtual host.
	client := attack.NewUnauthHTTPClient(opts, vars)

	// Try both the v1.0 and legacy well-known paths.
	cardPaths := []string{
		"/.well-known/agent-card.json",
		"/.well-known/agent.json",
	}

	// Headers to inject, in order of severity.
	probes := []headerProbe{
		{"Host", hostInjectCanary},
		{"X-Forwarded-Host", hostInjectCanary},
		{"X-Original-Host", hostInjectCanary},
		{"X-Forwarded-For", hostInjectCanary},
	}

	var findings []attack.Finding
	seen := map[string]int{}
	cardParsed := false
	var unobserved []string

	for _, path := range cardPaths {
		for _, probe := range probes {
			cardURL := endpoint.AppendPath(vars.BaseURL, path)
			probeName := path + " " + probe.header
			card, resp, probeUnobserved := fetchInjectedCardWithOutcome(ctx, client, cardURL, probeName, probe)
			unobserved = append(unobserved, probeUnobserved...)
			if resp == nil {
				continue
			}
			cardParsed = true

			reflections := findReflections(card, hostInjectCanary)
			if len(reflections) == 0 {
				continue
			}

			// Split reflections by trust-relevance. The dangerous case is the
			// canary landing in an authority/URL field (url, endpoint, *.url, or
			// any value that is itself a URL) - that is the agent's advertised
			// service location which other agents and registries trust and cache.
			// Both cases are RiskIndicators: the scanner proves only that the
			// server reflects the header into the card, not that an attacker can
			// set that header for a victim or that a cache serves the poisoned
			// card. A URL-field reflection carries higher severity because its
			// impact, if the header is influenceable, is service-URL takeover.
			var urlPaths, otherPaths []string
			for _, rf := range reflections {
				if isAuthorityField(rf.path) || strings.Contains(rf.value, "://") {
					urlPaths = append(urlPaths, rf.path)
				} else {
					otherPaths = append(otherPaths, rf.path)
				}
			}

			severity, confidence, reflectedIn := "medium", attack.RiskIndicator, otherPaths
			impact := "a non-URL field, which is a reflection primitive but not directly a " +
				"service-URL takeover; verify whether any consumer trusts this field"
			if len(urlPaths) > 0 {
				severity, confidence, reflectedIn = "high", attack.RiskIndicator, urlPaths
				impact = "an authority/URL field. An attacker who can influence this header " +
					"(via a caching layer, HTTP request smuggling, or cache poisoning) can make " +
					"other agents or registries that cache this card resolve the agent's service " +
					"URL to attacker-controlled infrastructure"
			}

			key := probe.header + "\x00" + strings.Join(reflectedIn, "\x00")
			previous, exists := seen[key]
			if exists && (findings[previous].Severity == "high" || severity != "high") {
				continue
			}
			finding := attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   severity,
				Confidence: confidence,
				Title: fmt.Sprintf(
					"A2A Agent Card reflects %q header value in field(s): %s",
					probe.header, strings.Join(reflectedIn, ", ")),
				Description: fmt.Sprintf(
					"The Agent Card endpoint at %s%s reflects the value of the %q header (%q) "+
						"into %s: %s.",
					vars.BaseURL, path, probe.header, probe.value, impact, strings.Join(reflectedIn, ", ")),
				Evidence: fmt.Sprintf(
					"GET %s%s: HTTP %d\n%s: %s\nReflected in field(s): %v\ncard content omitted",
					vars.BaseURL, path, resp.StatusCode, probe.header, probe.value, reflectedIn),
				Remediation:    e.rule.Remediation,
				TargetURL:      endpoint.AppendPath(vars.BaseURL, path),
				FingerprintKey: "header:" + probe.header,
			}
			if exists {
				findings[previous] = finding
			} else {
				seen[key] = len(findings)
				findings = append(findings, finding)
			}
		}
	}

	if len(unobserved) > 0 {
		detail := "unobserved header probes: " + strings.Join(unobserved, "; ")
		return findings, fmt.Errorf("%w: %s", attack.ErrInconclusive, detail)
	}
	if len(findings) == 0 && !cardParsed {
		return nil, fmt.Errorf("%w: no parseable agent card was served under %s for any injected "+
			"host header, so there was no card body in which to look for a reflection",
			attack.ErrInconclusive, vars.BaseURL)
	}
	return findings, nil
}

func fetchInjectedCardWithOutcome(ctx context.Context, client *attack.HTTPClient, cardURL, probeName string,
	probe headerProbe) (card map[string]interface{}, response *attack.Response, unobserved []string) {
	versionHeaders := cardVersionHeaders(cardURL)
	attempts := []map[string]string{versionHeaders}
	if len(versionHeaders) > 0 {
		attempts = append(attempts, nil)
	}
	for _, attempt := range attempts {
		headers := map[string]string{probe.header: probe.value}
		for name, value := range attempt {
			headers[name] = value
		}
		resp, err := client.GET(ctx, cardURL, headers)
		if err != nil || resp == nil {
			unobserved = append(unobserved, probeName+": no response")
			continue
		}
		if !resp.IsSuccess() {
			if resp.StatusCode == 408 || resp.StatusCode == 429 ||
				resp.StatusCode < 400 || resp.StatusCode >= 500 {
				unobserved = append(unobserved, fmt.Sprintf("%s: HTTP %d", probeName, resp.StatusCode))
			}
			continue
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			unobserved = append(unobserved, probeName+": invalid card JSON")
			continue
		}
		if err := protocola2a.ValidateAgentCard(resp.Body); err != nil {
			unobserved = append(unobserved, probeName+": invalid Agent Card")
			continue
		}
		return parsed, resp, unobserved
	}
	return nil, nil, unobserved
}

// reflection records where the canary was found and the value it appeared in.
type reflection struct {
	path  string
	value string
}

// findReflections returns canary-bearing fields in stable path order.
// The order keeps finding deduplication and output deterministic.
func findReflections(v interface{}, canary string) []reflection {
	var out []reflection
	walkJSON(v, "", canary, &out)
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func walkJSON(v interface{}, prefix, canary string, out *[]reflection) {
	switch vt := v.(type) {
	case map[string]interface{}:
		for k, val := range vt {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			walkJSON(val, key, canary, out)
		}
	case string:
		if strings.Contains(vt, canary) {
			*out = append(*out, reflection{path: prefix, value: vt})
		}
	case []interface{}:
		for i, item := range vt {
			walkJSON(item, fmt.Sprintf("%s[%d]", prefix, i), canary, out)
		}
	}
}

// isAuthorityField reports whether a dot-path's leaf key denotes a URL/authority
// field (url, uri, endpoint, or any key ending in "url"/"uri"). Array suffixes
// like "interfaces[2].url" are handled by splitting on the last dot.
func isAuthorityField(path string) bool {
	leaf := path
	if i := strings.LastIndex(path, "."); i >= 0 {
		leaf = path[i+1:]
	}
	if j := strings.Index(leaf, "["); j >= 0 {
		leaf = leaf[:j]
	}
	leaf = strings.ToLower(leaf)
	switch leaf {
	case "url", "uri", "endpoint":
		return true
	}
	return strings.HasSuffix(leaf, "url") || strings.HasSuffix(leaf, "uri")
}
