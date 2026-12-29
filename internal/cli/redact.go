package cli

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	attackpkg "github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/engine"
	"github.com/calbebop/batesian/internal/report"
)

type outputRedactor struct {
	display   string
	urls      []redactedURL
	secrets   []string
	secretSet map[string]struct{}
}

type redactedURL struct {
	raw      string
	display  string
	userinfo string
	query    string
}

var embeddedURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s<>"']+`)
var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

func newOutputRedactor(target string) outputRedactor {
	r := outputRedactor{display: attackpkg.RedactURL(target)}
	r.addURL(target)
	return r
}

func (r *outputRedactor) addURL(raw string) {
	if raw == "" {
		return
	}
	entry := redactedURL{raw: raw, display: attackpkg.RedactURL(raw)}
	candidate := raw
	if !strings.Contains(raw, "://") && strings.Contains(raw, "@") {
		candidate = "http://" + raw
	}
	if u, err := url.Parse(candidate); err == nil {
		if u.User != nil {
			entry.userinfo = u.User.String() + "@"
			if password, ok := u.User.Password(); ok {
				r.addSecret(password)
			}
		}
		entry.query = u.RawQuery
		for _, field := range strings.Split(u.RawQuery, "&") {
			key, rawValue, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			key, err := url.QueryUnescape(key)
			if err != nil || !credentialHeader(key) {
				continue
			}
			if len(rawValue) >= 4 {
				r.addSecret(rawValue)
			}
			if value, err := url.QueryUnescape(rawValue); err == nil && len(value) >= 4 {
				r.addSecret(value)
			}
		}
	}
	r.urls = append(r.urls, entry)
	sort.SliceStable(r.urls, func(i, j int) bool {
		return len(r.urls[i].raw) > len(r.urls[j].raw)
	})
}

func (r *outputRedactor) addSecret(secret string) {
	if secret == "" {
		return
	}
	variants := []string{secret}
	if len(secret) >= 4 {
		if quoted, err := json.Marshal(secret); err == nil {
			variants = append(variants, string(quoted[1:len(quoted)-1]))
		}
		for _, encoded := range []string{url.QueryEscape(secret), url.PathEscape(secret)} {
			variants = append(variants, encoded, percentEscape.ReplaceAllStringFunc(encoded, strings.ToLower))
		}
	}
	if r.secretSet == nil {
		r.secretSet = make(map[string]struct{}, len(variants))
	}
	for _, variant := range variants {
		if _, exists := r.secretSet[variant]; exists {
			continue
		}
		r.secretSet[variant] = struct{}{}
		r.secrets = append(r.secrets, variant)
	}
	sort.SliceStable(r.secrets, func(i, j int) bool {
		return len(r.secrets[i]) > len(r.secrets[j])
	})
}

func (r outputRedactor) displayTarget() string {
	return r.text(r.display)
}

func credentialHeader(name string) bool {
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	if name == "authorization" || name == "proxy-authorization" || name == "cookie" || name == "key" ||
		name == "apikey" || name == "x-apikey" || name == "auth" || name == "sig" || name == "code" ||
		strings.HasPrefix(name, "x-auth") || strings.HasSuffix(name, "-key") {
		return true
	}
	for _, part := range []string{"token", "secret", "credential", "password", "passwd", "passphrase", "session", "signature"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

func (r *outputRedactor) addCredentialHeader(name, value string) {
	if !credentialHeader(name) {
		return
	}
	r.addSecret(value)
	if strings.EqualFold(name, "cookie") {
		for _, part := range strings.Split(value, ";") {
			if _, cookieValue, ok := strings.Cut(part, "="); ok {
				cookieValue = strings.Trim(strings.TrimSpace(cookieValue), `"`)
				if len(cookieValue) >= 4 {
					r.addSecret(cookieValue)
					if decoded, err := url.PathUnescape(cookieValue); err == nil {
						r.addSecret(decoded)
					}
				}
			}
		}
		return
	}
	parts := strings.Fields(value)
	if len(parts) == 2 && len(parts[1]) >= 4 {
		switch strings.ToLower(parts[0]) {
		case "bearer", "basic", "token", "dpop":
			r.addSecret(parts[1])
		}
		if strings.EqualFold(parts[0], "basic") {
			if decoded, err := base64.StdEncoding.DecodeString(parts[1]); err == nil {
				if user, password, ok := strings.Cut(string(decoded), ":"); ok {
					if len(user) >= 4 {
						r.addSecret(user)
					}
					if len(password) >= 4 {
						r.addSecret(password)
					}
				}
			}
		}
	}
}

func (r outputRedactor) url(raw string) string {
	if raw == "" {
		return ""
	}
	return r.text(attackpkg.RedactURL(raw))
}

func (r outputRedactor) text(s string) string {
	for _, entry := range r.urls {
		s = strings.ReplaceAll(s, entry.raw, entry.display)
	}
	s = embeddedURL.ReplaceAllStringFunc(s, func(raw string) string {
		uri := strings.TrimRight(raw, ".,;)]}`")
		return attackpkg.RedactURL(uri) + raw[len(uri):]
	})
	for _, entry := range r.urls {
		if entry.userinfo != "" {
			s = strings.ReplaceAll(s, entry.userinfo, "")
		}
		if entry.query != "" {
			s = strings.ReplaceAll(s, "?"+entry.query, "?REDACTED")
		}
	}
	for _, secret := range r.secrets {
		s = strings.ReplaceAll(s, secret, "<redacted>")
	}
	return s
}

type redactedError struct {
	err  error
	text string
}

func (e redactedError) Error() string { return e.text }
func (e redactedError) Unwrap() error { return e.err }

func (r outputRedactor) err(err error) error {
	if err == nil {
		return nil
	}
	text := r.text(err.Error())
	if text == err.Error() {
		return err
	}
	return redactedError{err: err, text: text}
}

func (r outputRedactor) results(results []engine.RunResult) []engine.RunResult {
	out := make([]engine.RunResult, len(results))
	copy(out, results)
	for i := range out {
		out[i].SkipMsg = r.text(out[i].SkipMsg)
		if out[i].Err != nil {
			out[i].Err = r.err(out[i].Err)
		}
		out[i].Findings = append([]attackpkg.Finding(nil), results[i].Findings...)
		for j := range out[i].Findings {
			out[i].Findings[j] = r.finding(out[i].Findings[j])
		}
		out[i].TargetObjects = r.targetObjects(results[i].TargetObjects)
		out[i].BindingOutcomes = r.bindingOutcomes(results[i].BindingOutcomes)
	}
	return out
}

func (r outputRedactor) ruleOutcomes(results []engine.RunResult) []scanJSONRuleOutcome {
	out := buildRuleOutcomes(results)
	for i := range out {
		out[i].Reason = r.text(out[i].Reason)
		out[i].Error = r.text(out[i].Error)
		out[i].TargetObjects = r.targetObjects(out[i].TargetObjects)
		out[i].BindingOutcomes = r.bindingOutcomes(out[i].BindingOutcomes)
	}
	return out
}

func (r outputRedactor) bindingOutcomes(outcomes []attackpkg.BindingOutcome) []attackpkg.BindingOutcome {
	out := make([]attackpkg.BindingOutcome, len(outcomes))
	for i, outcome := range outcomes {
		outcome.Endpoint = r.url(outcome.Endpoint)
		outcome.Reason = r.text(outcome.Reason)
		out[i] = outcome
	}
	return out
}

func (r outputRedactor) targetObjects(objects []attackpkg.TargetObject) []attackpkg.TargetObject {
	out := make([]attackpkg.TargetObject, len(objects))
	for i, object := range objects {
		object.ID = r.text(object.ID)
		object.Name = r.text(object.Name)
		object.ParentID = r.text(object.ParentID)
		object.Endpoint = r.url(object.Endpoint)
		object.CleanupDetail = r.text(object.CleanupDetail)
		out[i] = object
	}
	return out
}

func (r outputRedactor) finding(f attackpkg.Finding) attackpkg.Finding {
	f.Title = r.text(f.Title)
	f.Description = r.text(f.Description)
	f.Evidence = r.text(f.Evidence)
	f.Remediation = r.text(f.Remediation)
	f.TargetURL = r.url(f.TargetURL)
	f.Chain = append([]attackpkg.ChainStep(nil), f.Chain...)
	for i := range f.Chain {
		f.Chain[i].Principal = r.text(f.Chain[i].Principal)
		f.Chain[i].Action = r.text(f.Chain[i].Action)
		f.Chain[i].Outcome = r.text(f.Chain[i].Outcome)
	}
	f.Related = append([]attackpkg.Finding(nil), f.Related...)
	for i := range f.Related {
		f.Related[i] = r.finding(f.Related[i])
	}
	return f
}

func (r outputRedactor) value(v any) any {
	switch v := v.(type) {
	case string:
		if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
			return r.url(v)
		}
		return r.text(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			left, right := r.text(keys[i]) == keys[i], r.text(keys[j]) == keys[j]
			if left != right {
				return left
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			base := r.text(k)
			name := base
			for n := 2; ; n++ {
				if _, exists := out[name]; !exists {
					break
				}
				name = fmt.Sprintf("%s (%d)", base, n)
			}
			out[name] = r.value(v[k])
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = r.value(item)
		}
		return out
	default:
		return v
	}
}

func (r outputRedactor) a2aProbeResult(p *report.ProbeResult) {
	p.Name = r.text(p.Name)
	p.Description = r.text(p.Description)
	p.URL = r.url(p.URL)
	p.Version = r.text(p.Version)
	p.Provider = r.text(p.Provider)
	p.ProtocolVersion = r.text(p.ProtocolVersion)
	for i := range p.SecuritySchemes {
		p.SecuritySchemes[i] = r.text(p.SecuritySchemes[i])
	}
	for i := range p.Skills {
		p.Skills[i].ID = r.text(p.Skills[i].ID)
		p.Skills[i].Name = r.text(p.Skills[i].Name)
		p.Skills[i].Description = r.text(p.Skills[i].Description)
		for j := range p.Skills[i].Tags {
			p.Skills[i].Tags[j] = r.text(p.Skills[i].Tags[j])
		}
	}
	for i := range p.Flags {
		p.Flags[i].Message = r.text(p.Flags[i].Message)
	}
}

func (r outputRedactor) mcpProbeResult(p *report.MCPProbeResult) {
	p.ServerName = r.text(p.ServerName)
	p.ServerVersion = r.text(p.ServerVersion)
	p.ServerTitle = r.text(p.ServerTitle)
	p.URL = r.url(p.URL)
	p.ProtocolVersion = r.text(p.ProtocolVersion)
	for i := range p.Tools {
		p.Tools[i].Name = r.text(p.Tools[i].Name)
		p.Tools[i].Description = r.text(p.Tools[i].Description)
	}
	for i := range p.Resources {
		p.Resources[i].URI = r.url(p.Resources[i].URI)
		p.Resources[i].MimeType = r.text(p.Resources[i].MimeType)
	}
	for i := range p.Prompts {
		p.Prompts[i].Name = r.text(p.Prompts[i].Name)
	}
	for i := range p.Flags {
		p.Flags[i].Message = r.text(p.Flags[i].Message)
	}
}
