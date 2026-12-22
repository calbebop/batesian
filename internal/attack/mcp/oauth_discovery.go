package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

var oauthServerMetadataPaths = []string{
	"/.well-known/oauth-authorization-server",
	"/.well-known/openid-configuration",
}

// readOAuthMetadata distinguishes an absent document from one that could not be read.
func readOAuthMetadata(ctx context.Context, client *attack.HTTPClient, baseURL, path string) (*attack.Response, string) {
	var incomplete []string
	for _, metadataURL := range oauthWellKnownURLs(baseURL, path) {
		displayURL := attack.RedactURL(metadataURL)
		resp, err := client.GETOAuthUnauth(ctx, metadataURL)
		if err != nil || resp == nil {
			incomplete = append(incomplete, displayURL+" did not answer")
			continue
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			incomplete = append(incomplete, fmt.Sprintf("%s returned HTTP %d", displayURL, resp.StatusCode))
			continue
		}
		if !resp.IsJSON() {
			incomplete = append(incomplete, displayURL+" returned invalid JSON")
			continue
		}
		if path == "/.well-known/oauth-protected-resource" && !prmMatchesTarget(baseURL, resp.JSONField("resource"), resp.URL, "") {
			incomplete = append(incomplete, "protected-resource metadata resource does not match the target")
			continue
		}
		return resp, ""
	}
	return nil, strings.Join(incomplete, "; ")
}

func oauthWellKnownURLs(baseURL, wellKnownPath string) []string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	origin := u.Scheme + "://" + u.Host
	if wellKnownPath == "/.well-known/oauth-protected-resource" {
		seen := map[string]bool{}
		var urls []string
		for _, candidate := range endpointCandidates(baseURL) {
			parsed, err := url.Parse(candidate)
			if err != nil || parsed.Fragment != "" {
				continue
			}
			resourcePath := parsed.EscapedPath()
			if resourcePath == "/" {
				resourcePath = ""
			}
			if resourcePath == "" && parsed.RawQuery == "" {
				continue
			}
			metadataURL := origin + wellKnownPath + resourcePath
			if parsed.RawQuery != "" {
				metadataURL += "?" + parsed.RawQuery
			}
			if !seen[metadataURL] {
				seen[metadataURL] = true
				urls = append(urls, metadataURL)
			}
		}
		return append(urls, origin+wellKnownPath)
	}
	resourcePath := strings.TrimSuffix(u.EscapedPath(), "/")
	var urls []string
	if resourcePath != "" {
		urls = append(urls, origin+wellKnownPath+resourcePath)
	}
	urls = append(urls, origin+wellKnownPath)
	if resourcePath != "" && wellKnownPath == "/.well-known/openid-configuration" {
		urls = append(urls, origin+resourcePath+wellKnownPath)
	}
	return urls
}

func oauthDiscoveryIncomplete(reasons []string) error {
	if len(reasons) == 0 {
		return nil
	}
	return fmt.Errorf("%w: OAuth metadata could not be checked: %s", attack.ErrInconclusive, strings.Join(reasons, "; "))
}

const maxOAuthIssuers = 3

type oauthIssuerFields struct {
	issuer       string
	fields       map[string]string
	reason       string
	notAttempted bool
}

// discoverOAuthIssuerFields keeps each advertised issuer's result separate.
func discoverOAuthIssuerFields(ctx context.Context, client *attack.HTTPClient, baseURL string, opts attack.Options, fields ...string) ([]oauthIssuerFields, error) {
	var incomplete []string
	var resource *attack.Response
	advertised, challengedEndpoint, _, _ := probeWWWAuthenticateResourceMetadata(ctx, client, baseURL)
	if advertised != "" {
		resp, err := client.GETOAuthUnauth(ctx, advertised)
		if err != nil || resp == nil {
			return nil, fmt.Errorf("%w: advertised protected-resource metadata could not be read", attack.ErrInconclusive)
		}
		if resp.StatusCode != http.StatusOK || !resp.IsJSON() {
			return nil, fmt.Errorf("%w: advertised protected-resource metadata returned HTTP %d or invalid JSON", attack.ErrInconclusive, resp.StatusCode)
		}
		resource = resp
	} else {
		var reason string
		resource, reason = readOAuthMetadata(ctx, client, baseURL, "/.well-known/oauth-protected-resource")
		if reason != "" {
			incomplete = append(incomplete, reason)
		}
	}
	if resource != nil {
		var metadata struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
		}
		if json.Unmarshal(resource.Body, &metadata) != nil || !prmMatchesTarget(baseURL, metadata.Resource, resource.URL, challengedEndpoint) || len(metadata.AuthorizationServers) == 0 {
			return nil, fmt.Errorf("%w: protected-resource metadata does not identify this resource and its authorization servers", attack.ErrInconclusive)
		}
		issuers := make([]string, 0, min(len(metadata.AuthorizationServers), maxOAuthIssuers))
		seen := make(map[string]bool, len(metadata.AuthorizationServers))
		extra := 0
		for _, issuer := range metadata.AuthorizationServers {
			if !seen[issuer] {
				seen[issuer] = true
				if len(issuers) < maxOAuthIssuers {
					issuers = append(issuers, issuer)
				} else {
					extra++
				}
			}
		}
		results := make([]oauthIssuerFields, 0, len(issuers)+1)
		for _, issuer := range issuers {
			result := oauthIssuerFields{issuer: attack.RedactURL(issuer)}
			if !validAuthorizationServerIssuer(issuer) {
				result.reason = "advertised authorization server issuer URL is invalid or insecure"
				results = append(results, result)
				continue
			}
			if err := client.ValidateOAuthEndpoint(issuer); err != nil {
				result.reason = "advertised authorization server is outside authorized OAuth origins; use --oauth-origin for a trusted issuer"
				results = append(results, result)
				continue
			}
			values, reasons, err := discoverIssuerFields(ctx, client, issuer, true, fields...)
			if err != nil {
				result.reason = err.Error()
				results = append(results, result)
				continue
			}
			if values != nil {
				result.fields = values
			} else if len(reasons) > 0 {
				result.reason = strings.Join(reasons, "; ")
			} else {
				result.reason = "authorization-server metadata is unavailable or lacks required fields"
			}
			results = append(results, result)
		}
		if extra > 0 {
			results = append(results, oauthIssuerFields{
				issuer:       "<additional authorization servers>",
				reason:       fmt.Sprintf("%d distinct issuers not attempted; limit is %d", extra, maxOAuthIssuers),
				notAttempted: true,
			})
		}
		return results, nil
	}
	values, reasons, err := discoverIssuerFields(ctx, client, baseURL, false, fields...)
	if err != nil {
		return nil, err
	}
	incomplete = append(incomplete, reasons...)
	if values == nil || len(incomplete) != 0 {
		return nil, oauthDiscoveryIncomplete(incomplete)
	}
	if opts.MCPLegacyOAuthDiscovery {
		return []oauthIssuerFields{{issuer: attack.RedactURL(baseURL), fields: values}}, nil
	}
	// Before 2025-06-18, MCP used same-origin authorization-server discovery.
	// Later revisions require protected-resource metadata to bind an issuer to
	// the MCP endpoint. A colocated OAuth server alone is not that binding.
	vars := attack.NewVars(baseURL, "")
	anon := attack.NewUnauthHTTPClient(opts, vars)
	gate := probeResourceMetadataGate(ctx, client, anon, baseURL)
	if !gate.verified || gate.method != "initialize" || gate.version != "2025-03-26" {
		return nil, fmt.Errorf("%w: same-origin authorization-server metadata is not linked to a verified legacy MCP OAuth endpoint", attack.ErrInconclusive)
	}
	return []oauthIssuerFields{{issuer: attack.RedactURL(baseURL), fields: values}}, nil
}

// prmMatchesTarget enforces RFC 9728's exact resource binding.
func prmMatchesTarget(targetURL, resourceURL, metadataURL, challengedEndpoint string) bool {
	expected := challengedEndpoint
	if expected == "" {
		var ok bool
		expected, ok = wellKnownResourceIdentifier(metadataURL)
		if !ok {
			return false
		}
	}
	if resourceURL != expected {
		return false
	}
	if challengedEndpoint != "" || resourceURL == targetURL {
		return true
	}
	for _, candidate := range endpointCandidates(targetURL) {
		if candidate == resourceURL {
			return true
		}
	}
	return false
}

func wellKnownResourceIdentifier(metadataURL string) (string, bool) {
	u, err := url.Parse(metadataURL)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", false
	}
	const prefix = "/.well-known/oauth-protected-resource"
	path := u.EscapedPath()
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		return "", false
	}
	resource := u.Scheme + "://" + u.Host + strings.TrimPrefix(path, prefix)
	if u.RawQuery != "" {
		resource += "?" + u.RawQuery
	}
	return resource, true
}

func discoverIssuerFields(ctx context.Context, client *attack.HTTPClient, issuer string, checkIssuer bool, fields ...string) (map[string]string, []string, error) {
	var incomplete []string
	locationIssuer := strings.TrimSuffix(issuer, "/")
	for _, path := range oauthServerMetadataPaths {
		for _, metadataURL := range oauthWellKnownURLs(issuer, path) {
			displayURL := attack.RedactURL(metadataURL)
			if checkIssuer && metadataIssuerForURL(metadataURL, path) != locationIssuer {
				continue
			}
			resp, err := client.GETOAuthUnauth(ctx, metadataURL)
			if err != nil || resp == nil {
				incomplete = append(incomplete, displayURL+" did not answer")
				continue
			}
			if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
				continue
			}
			if resp.StatusCode != http.StatusOK || !resp.IsJSON() {
				incomplete = append(incomplete, fmt.Sprintf("%s returned HTTP %d or invalid JSON", displayURL, resp.StatusCode))
				continue
			}
			expectedIssuer := issuer
			if !checkIssuer {
				expectedIssuer = metadataIssuerForURL(metadataURL, path)
			}
			observedIssuer := resp.JSONField("issuer")
			trailingSlashIssuer := !checkIssuer && strings.HasSuffix(issuer, "/") &&
				expectedIssuer == locationIssuer && observedIssuer == issuer
			if expectedIssuer == "" || (observedIssuer != expectedIssuer && !trailingSlashIssuer) {
				incomplete = append(incomplete, displayURL+" issuer does not match the expected authorization server")
				continue
			}
			values := make(map[string]string, len(fields))
			complete := true
			for _, field := range fields {
				value := resp.JSONField(field)
				if value == "" {
					complete = false
					break
				}
				values[field] = value
			}
			if !complete {
				continue
			}
			for _, field := range fields {
				if err := client.ValidateOAuthEndpoint(values[field]); err != nil {
					return nil, incomplete, fmt.Errorf("%w: authorization-server metadata contains an invalid or unapproved %s", attack.ErrInconclusive, field)
				}
			}
			return values, nil, nil
		}
	}
	return nil, incomplete, nil
}

func metadataIssuerForURL(metadataURL, wellKnownPath string) string {
	u, err := url.Parse(metadataURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	path := u.EscapedPath()
	origin := u.Scheme + "://" + u.Host
	if strings.HasPrefix(path, wellKnownPath) {
		return origin + strings.TrimPrefix(path, wellKnownPath)
	}
	if wellKnownPath == "/.well-known/openid-configuration" && strings.HasSuffix(path, wellKnownPath) {
		return origin + strings.TrimSuffix(path, wellKnownPath)
	}
	return ""
}
