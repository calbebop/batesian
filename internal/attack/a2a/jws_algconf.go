package a2a

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
)

// JWSAlgConfExecutor flags risky Agent Card signature metadata. It does not
// verify signatures or demonstrate a verifier bypass.
type JWSAlgConfExecutor struct {
	rule attack.RuleContext
}

// NewJWSAlgConfExecutor creates an executor for the agent-card-jws-algconf attack type.
func init() {
	attack.Register("agent-card-jws-algconf", func(rc attack.RuleContext) attack.Executor { return NewJWSAlgConfExecutor(rc) })
}

func NewJWSAlgConfExecutor(r attack.RuleContext) *JWSAlgConfExecutor {
	return &JWSAlgConfExecutor{rule: r}
}

func (e *JWSAlgConfExecutor) Execute(ctx context.Context, target string, opts attack.Options) (findings []attack.Finding, err error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewHTTPClient(opts, vars)

	cardURL := endpoint.AppendPath(vars.BaseURL, "/.well-known/agent-card.json")
	resp, cardReadReason := fetchCardResponseWithOutcome(ctx, client, cardURL)
	cardURL = attack.RedactURL(cardURL)
	if cardReadReason != "" {
		defer func() {
			for i := range findings {
				findings[i].Evidence += "\nunobserved Agent Card read at " + cardURL + ": " + cardReadReason
			}
			if err == nil {
				err = attack.ErrInconclusive
			}
			err = fmt.Errorf("%w: unobserved Agent Card read at %s: %s", err, cardURL, cardReadReason)
		}()
	}
	if resp == nil {
		// The rule analyses signatures on the card. Without one it was not
		// exercised, and reporting clean would read as "the signatures are
		// sound" for a target that served no card at all. This holds even when
		// the target is plainly an A2A agent by other evidence: a card rule with
		// no card has nothing to say either way.
		return nil, fmt.Errorf("%w: no agent card was served at %s, and this rule analyses the "+
			"JWS signatures on the card", attack.ErrInconclusive, cardURL)
	}

	var card map[string]interface{}
	if err := json.Unmarshal(resp.Body, &card); err != nil || card == nil {
		return nil, fmt.Errorf("%w: the agent card at %s is not a JSON object, so its JWS "+
			"signatures could not be analysed", attack.ErrInconclusive, cardURL)
	}
	if _, ok := card["name"].(string); !ok {
		return nil, fmt.Errorf("%w: the agent card at %s has no valid name",
			attack.ErrInconclusive, cardURL)
	}

	agentHost := hostnameOnly(vars.BaseURL)

	var sigsRaw []interface{}
	if raw, present := card["signatures"]; present {
		var ok bool
		sigsRaw, ok = raw.([]interface{})
		if !ok {
			return nil, fmt.Errorf("%w: signatures on the Agent Card at %s are not an array",
				attack.ErrInconclusive, cardURL)
		}
	}

	// If no signatures are present but the card advertises extended card support,
	// emit an informational finding - no cryptographic integrity guarantee exists.
	if len(sigsRaw) == 0 {
		if card["supportsAuthenticatedExtendedCard"] == true {
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "info",
				Confidence: attack.RiskIndicator,
				Title:      "A2A agent card has no JWS signatures despite advertising authenticated extended card",
				Description: "The agent card advertises supportsAuthenticatedExtendedCard but publishes " +
					"no JWS signatures. Without signatures, agent cards can be spoofed by DNS hijacking " +
					"or MITM. Clients have no cryptographic basis for trusting card contents.",
				Evidence:       fmt.Sprintf("GET %s -> HTTP %d, no signatures field", cardURL, resp.StatusCode),
				Remediation:    e.rule.Remediation,
				TargetURL:      cardURL,
				FingerprintKey: "unsigned-extended-card",
			})
		}
		return findings, nil
	}

	var unreadable []int
	for i, sigRaw := range sigsRaw {
		sig, ok := parseCardSignature(sigRaw)
		if !ok {
			unreadable = append(unreadable, i)
			continue
		}
		alg, _ := sig.protectedHeader["alg"].(string)
		jku, _ := sig.protectedHeader["jku"].(string)
		header, signature := sig.header, sig.signature
		key := func(kind string) string { return signatureFindingKey(kind, sig) }

		// Check 1: alg:none or missing protected alg
		switch alg {
		case "none":
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "critical",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("A2A agent card signatures[%d] declares alg:none", i),
				Description: "The protected header declares an unsigned JWS algorithm. " +
					"Clients that require an authenticated card must reject it; a client that " +
					"accepts unsigned cards could accept a forged card. This check does not test a client.",
				Evidence:       fmt.Sprintf("signatures[%d].protected.alg: none; protected header omitted", i),
				Remediation:    e.rule.Remediation,
				TargetURL:      cardURL,
				FingerprintKey: key("alg:none"),
			})
		case "":
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "medium",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("A2A agent card signatures[%d] is missing a protected alg", i),
				Description: "A2A requires alg in the protected JWS header. This signature " +
					"does not meet that requirement; missing alg does not show that any client " +
					"accepts a forged card.",
				Evidence:       fmt.Sprintf("signatures[%d].protected.alg: missing; protected header omitted", i),
				Remediation:    e.rule.Remediation,
				TargetURL:      cardURL,
				FingerprintKey: key("alg:missing"),
			})
		}

		// Check 2: symmetric algorithms unsuitable for public card verification
		if strings.HasPrefix(alg, "HS") {
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "high",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("A2A agent card signatures[%d] uses an HS-prefixed algorithm", i),
				Description: "A symmetric JWS algorithm requires the verifier to hold the same " +
					"key as the signer. For a public agent card, every verifying client must share the " +
					"signing secret. A verifier that accepts an untrusted algorithm could also " +
					"be vulnerable to key confusion.",
				Evidence:       fmt.Sprintf("signatures[%d].protected.alg: HS-prefixed; protected header omitted", i),
				Remediation:    e.rule.Remediation,
				TargetURL:      cardURL,
				FingerprintKey: key("alg:hs"),
			})
		}

		// Check 3: empty signature value with non-none alg
		if signature == "" && alg != "none" {
			findings = append(findings, attack.Finding{
				RuleID:     e.rule.ID,
				RuleName:   e.rule.Name,
				Severity:   "critical",
				Confidence: attack.RiskIndicator,
				Title:      fmt.Sprintf("A2A agent card signatures[%d] has empty signature value", i),
				Description: "The signature field is empty but alg is not \"none\". This card will " +
					"fail verification in correct implementations but may silently pass broken ones " +
					"that skip the signature bytes check.",
				Evidence:       fmt.Sprintf("signatures[%d]: non-none alg, empty signature; protected header omitted", i),
				Remediation:    e.rule.Remediation,
				TargetURL:      cardURL,
				FingerprintKey: key("signature:empty"),
			})
		}

		// Check 4: review cross-host key sources; require HTTPS.
		if jku != "" {
			jkuURL, _ := url.Parse(jku)
			jkuHost := hostnameOnly(jku)
			if jkuURL != nil && strings.EqualFold(jkuURL.Scheme, "https") &&
				agentHost != "" && jkuHost != "" && !strings.EqualFold(jkuHost, agentHost) {
				findings = append(findings, attack.Finding{
					RuleID:     e.rule.ID,
					RuleName:   e.rule.Name,
					Severity:   "info",
					Confidence: attack.RiskIndicator,
					Title:      fmt.Sprintf("A2A agent card signatures[%d] uses a cross-host JWS key source", i),
					Description: "The protected jku points to a different host than the agent. " +
						"This is allowed by A2A and can be intentional; the scanner cannot establish " +
						"whether the key source is trusted by clients.",
					Evidence: fmt.Sprintf("signatures[%d].protected.jku: host differs from agent host; URL omitted", i),
					Remediation: "Confirm that clients trust this JWKS host and bind its keys to the expected agent. " +
						"Do not accept arbitrary jku values from untrusted cards.",
					TargetURL:      cardURL,
					FingerprintKey: key("jku:cross-host"),
				})
			}
			if jkuURL != nil && strings.EqualFold(jkuURL.Scheme, "http") {
				findings = append(findings, attack.Finding{
					RuleID:     e.rule.ID,
					RuleName:   e.rule.Name,
					Severity:   "high",
					Confidence: attack.RiskIndicator,
					Title:      fmt.Sprintf("A2A agent card signatures[%d] jku uses plaintext HTTP", i),
					Description: "The jku URL uses HTTP instead of HTTPS. An attacker with network access " +
						"can intercept the JWKS fetch and substitute malicious keys.",
					Evidence:       fmt.Sprintf("signatures[%d].protected.jku: HTTP scheme; URL omitted", i),
					Remediation:    e.rule.Remediation,
					TargetURL:      cardURL,
					FingerprintKey: key("jku:http"),
				})
			}
		}

		// Check 5: jku in the unprotected header - outside signature coverage
		if header != nil {
			if unprotectedJKU, ok := header["jku"].(string); ok && unprotectedJKU != "" {
				findings = append(findings, attack.Finding{
					RuleID:     e.rule.ID,
					RuleName:   e.rule.Name,
					Severity:   "medium",
					Confidence: attack.RiskIndicator,
					Title:      fmt.Sprintf("A2A agent card signatures[%d] has an unprotected jku", i),
					Description: "The jku field is outside signature coverage. This is risky if clients " +
						"use it to choose a trusted key source without independently binding the key to the agent. " +
						"The scanner cannot determine the verifier's trust policy.",
					Evidence: fmt.Sprintf("signatures[%d].header.jku: present outside signature; URL omitted", i),
					Remediation: "Put jku in the protected header, or ensure clients pin the expected " +
						"key source and reject untrusted key URLs.",
					TargetURL:      cardURL,
					FingerprintKey: key("jku:unprotected"),
				})
			}
		}
	}

	if len(unreadable) > 0 {
		return findings, fmt.Errorf("%w: Agent Card signature entries %v at %s could not be inspected",
			attack.ErrInconclusive, unreadable, cardURL)
	}
	return findings, nil
}

type cardSignature struct {
	protectedHeader map[string]interface{}
	header          map[string]interface{}
	signature       string
}

func signatureFindingKey(kind string, sig cardSignature) string {
	field := func(values map[string]interface{}, name string) string {
		value, _ := values[name].(string)
		return value
	}
	metadata := fmt.Sprintf("%q:%q:%q:%q:%q",
		field(sig.protectedHeader, "alg"), field(sig.protectedHeader, "kid"),
		field(sig.protectedHeader, "jku"), field(sig.header, "kid"), field(sig.header, "jku"))
	sum := sha256.Sum256([]byte(metadata))
	return fmt.Sprintf("%s:%x", kind, sum)
}

func parseCardSignature(raw interface{}) (cardSignature, bool) {
	sig, ok := raw.(map[string]interface{})
	if !ok {
		return cardSignature{}, false
	}
	protected, ok := sig["protected"].(string)
	if !ok {
		return cardSignature{}, false
	}
	signature, ok := sig["signature"].(string)
	if !ok {
		return cardSignature{}, false
	}
	if _, err := base64.RawURLEncoding.DecodeString(signature); err != nil {
		return cardSignature{}, false
	}
	var header map[string]interface{}
	if rawHeader, present := sig["header"]; present {
		header, ok = rawHeader.(map[string]interface{})
		if !ok {
			return cardSignature{}, false
		}
	}
	protectedJSON, err := base64.RawURLEncoding.DecodeString(protected)
	if err != nil {
		return cardSignature{}, false
	}
	var protectedHeader map[string]interface{}
	if json.Unmarshal(protectedJSON, &protectedHeader) != nil || protectedHeader == nil {
		return cardSignature{}, false
	}
	for _, key := range []string{"alg", "jku"} {
		if value, present := protectedHeader[key]; present {
			if _, ok := value.(string); !ok {
				return cardSignature{}, false
			}
		}
	}
	if value, present := header["jku"]; present {
		if _, ok := value.(string); !ok {
			return cardSignature{}, false
		}
	}
	return cardSignature{
		protectedHeader: protectedHeader,
		header:          header,
		signature:       signature,
	}, true
}

func hostnameOnly(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
