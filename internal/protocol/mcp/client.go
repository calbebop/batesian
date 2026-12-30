// Package mcp provides a lightweight MCP protocol client for reconnaissance.
package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/calbebop/batesian/internal/endpoint"
	"github.com/calbebop/batesian/internal/httpx"
	"github.com/calbebop/batesian/internal/sse"
)

const (
	defaultTimeout = 10 * time.Second
	maxBodyBytes   = 32 << 20 // 32 MB; see internal/attack.maxBody
	maxListPages   = 10       // cap on pagination for tools/resources/prompts listings
)

// candidatePaths are tried in order when discovering the MCP endpoint.
var candidatePaths = []string{"/mcp", "/", "/api", "/rpc"}

var errModernUnavailable = errors.New("modern MCP discovery unavailable")
var errInitializedRejected = errors.New("MCP initialized notification failed")

// Client is a lightweight MCP protocol client for use by the probe command.
type Client struct {
	http        *http.Client
	baseURL     string
	bearerToken string

	// proxyErr records an unusable --proxy value so NewClient can report it
	// rather than let the scan run with interception silently bypassed.
	proxyErr error
}

// ClientOption configures a Client.
type ClientOption func(*Client)

// WithTimeout sets the HTTP request timeout.
func WithTimeout(d time.Duration) ClientOption {
	return func(c *Client) { c.http.Timeout = d }
}

// WithBearerToken attaches an Authorization: Bearer header to every request.
func WithBearerToken(token string) ClientOption {
	return func(c *Client) { c.bearerToken = token }
}

// WithProxy routes requests through an intercepting proxy. An empty value leaves
// the environment in charge (HTTPS_PROXY, HTTP_PROXY, NO_PROXY), which is also the
// default: a bare &http.Transport{} ignores the environment, so before this the
// recon path proxied nothing even when the operator had set HTTPS_PROXY.
//
// An unusable value is reported at construction rather than dropped, so a mistyped
// proxy cannot silently bypass interception.
func WithProxy(raw string) ClientOption {
	return func(c *Client) {
		proxy, err := httpx.ProxyFunc(raw)
		if err != nil {
			c.proxyErr = err
			return
		}
		if t, ok := c.http.Transport.(*http.Transport); ok {
			t.Proxy = proxy
		}
	}
}

// WithSkipTLSVerify disables TLS certificate verification.
func WithSkipTLSVerify() ClientOption {
	return func(c *Client) {
		if t, ok := c.http.Transport.(*http.Transport); ok {
			if t.TLSClientConfig == nil {
				t.TLSClientConfig = &tls.Config{} //nolint:gosec
			}
			t.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec
		}
	}
}

// NewClient creates a new MCP client for the given base URL.
func NewClient(baseURL string, opts ...ClientOption) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, errors.New("invalid target URL syntax")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("target URL must use http or https scheme, got %q", u.Scheme)
	}
	if u.Opaque != "" || u.Hostname() == "" || u.User != nil || strings.Contains(baseURL, "#") {
		return nil, errors.New("target URL must have a host and no userinfo or fragment")
	}
	c := &Client{
		http: &http.Client{
			Timeout: defaultTimeout,
			// Do not follow redirects. Matches the scan client (attack/http.go): a
			// redirect on initialize or server/discover would otherwise be followed
			// and the final response read as the MCP server's.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{}, Proxy: http.ProxyFromEnvironment}, //nolint:gosec
		},
		baseURL: u.String(),
	}
	for _, o := range opts {
		o(c)
	}
	if c.proxyErr != nil {
		return nil, c.proxyErr
	}

	return c, nil
}

// Session identifies the MCP wire used for probe requests.
type Session struct {
	Endpoint        string
	SessionID       string
	ProtocolVersion string
	ServerInfo      ServerInfo
	Capabilities    map[string]interface{}
	Modern          bool
	nextLegacyID    atomic.Int64
}

func (s *Session) listID(modernID int) int {
	if s.Modern {
		return modernID
	}
	return int(s.nextLegacyID.Add(1)) + 1 // initialize used ID 1
}

func (s *Session) setRequestHeaders(req *http.Request) {
	if !s.Modern && s.ProtocolVersion != "" {
		req.Header.Set("Mcp-Protocol-Version", s.ProtocolVersion)
	}
	if s.SessionID != "" {
		req.Header.Set("Mcp-Session-Id", s.SessionID)
	}
}

// ServerInfo holds the server's advertised identity.
type ServerInfo struct {
	Name    string
	Version string
	Title   string
}

// Tool is a callable function exposed by an MCP server.
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]interface{}
}

// Resource is a data source exposed by an MCP server.
type Resource struct {
	URI         string
	Name        string
	MimeType    string
	Description string
}

// Prompt is a reusable prompt template exposed by an MCP server.
type Prompt struct {
	Name        string
	Description string
	Arguments   []PromptArgument
}

// PromptArgument is a named parameter for a prompt template.
type PromptArgument struct {
	Name     string
	Required bool
}

// Initialize performs the MCP initialize handshake and returns a Session.
// It tries candidate endpoints until one succeeds.
func (c *Client) Initialize(ctx context.Context) (*Session, error) {
	candidates := endpoint.Candidates(c.baseURL, candidatePaths)
	for _, ep := range candidates {
		session, err := c.tryInitialize(ctx, ep)
		if err == nil {
			return session, nil
		}
		if errors.Is(err, errInitializedRejected) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no MCP server found at %s (tried %v)", c.baseURL, candidates)
}

// Connect prefers modern discovery and falls back to the legacy handshake.
func (c *Client) Connect(ctx context.Context) (*Session, error) {
	candidates := endpoint.Candidates(c.baseURL, candidatePaths)
	for _, ep := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if session, err := c.tryDiscover(ctx, ep); err == nil {
			return session, nil
		} else if !errors.Is(err, errModernUnavailable) {
			return nil, err
		}
		if session, err := c.tryInitialize(ctx, ep); err == nil {
			return session, nil
		} else if errors.Is(err, errInitializedRejected) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no MCP server found at %s (tried %v)", c.baseURL, candidates)
}

// CloseSession releases a legacy Streamable HTTP session when the server permits it.
func (c *Client) CloseSession(ctx context.Context, s *Session) {
	if s == nil || s.Modern || s.SessionID == "" {
		return
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(closeCtx, http.MethodDelete, s.Endpoint, nil)
	if err != nil {
		return
	}
	s.setRequestHeaders(req)
	req.Header.Set("User-Agent", "batesian/dev (https://github.com/calbebop/batesian)")
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	resp, err := c.http.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

// ListTools returns the complete tool listing or an error.
func (c *Client) ListTools(ctx context.Context, s *Session) ([]Tool, error) {
	var tools []Tool
	err := c.listPages(ctx, s, 10, "tools/list", "tools", func(items []interface{}) error {
		for _, t := range items {
			tm, ok := t.(map[string]interface{})
			if !ok {
				return fmt.Errorf("invalid tool entry")
			}
			name := strField(tm, "name")
			if name == "" {
				return fmt.Errorf("tool entry has no name")
			}
			tool := Tool{
				Name:        name,
				Description: strField(tm, "description"),
			}
			if schema, ok := tm["inputSchema"].(map[string]interface{}); ok {
				tool.InputSchema = schema
			}
			tools = append(tools, tool)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return tools, nil
}

// ListResources returns the complete resource listing or an error.
func (c *Client) ListResources(ctx context.Context, s *Session) ([]Resource, error) {
	var resources []Resource
	err := c.listPages(ctx, s, 11, "resources/list", "resources", func(items []interface{}) error {
		for _, r := range items {
			rm, ok := r.(map[string]interface{})
			if !ok {
				return fmt.Errorf("invalid resource entry")
			}
			uri := strField(rm, "uri")
			if uri == "" {
				return fmt.Errorf("resource entry has no URI")
			}
			resources = append(resources, Resource{
				URI:         uri,
				Name:        strField(rm, "name"),
				MimeType:    strField(rm, "mimeType"),
				Description: strField(rm, "description"),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return resources, nil
}

// ListPrompts returns the complete prompt listing or an error.
func (c *Client) ListPrompts(ctx context.Context, s *Session) ([]Prompt, error) {
	var prompts []Prompt
	err := c.listPages(ctx, s, 12, "prompts/list", "prompts", func(items []interface{}) error {
		for _, p := range items {
			pm, ok := p.(map[string]interface{})
			if !ok {
				return fmt.Errorf("invalid prompt entry")
			}
			name := strField(pm, "name")
			if name == "" {
				return fmt.Errorf("prompt entry has no name")
			}
			prompt := Prompt{
				Name:        name,
				Description: strField(pm, "description"),
			}
			if args, ok := pm["arguments"].([]interface{}); ok {
				for _, a := range args {
					am, ok := a.(map[string]interface{})
					if !ok {
						continue
					}
					req, _ := am["required"].(bool)
					prompt.Arguments = append(prompt.Arguments, PromptArgument{
						Name:     strField(am, "name"),
						Required: req,
					})
				}
			}
			prompts = append(prompts, prompt)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return prompts, nil
}

// tryInitialize attempts the full MCP handshake against a single endpoint.
func (c *Client) tryInitialize(ctx context.Context, ep string) (*Session, error) {
	body, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocolVersion": "2025-11-25", // matches the scan path's latestStable
			"capabilities": map[string]interface{}{
				"tools":     map[string]interface{}{},
				"resources": map[string]interface{}{},
				"prompts":   map[string]interface{}{},
			},
			"clientInfo": map[string]interface{}{"name": "batesian", "version": "1.0"},
		},
	})

	req, err := c.newRequest(ctx, ep, body)
	if err != nil {
		return nil, err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, ep)
	}

	sessionID := resp.Header.Get("Mcp-Session-Id")
	session := &Session{Endpoint: ep, SessionID: sessionID, ProtocolVersion: "2025-11-25"}
	connected := false
	defer func() {
		if !connected {
			c.CloseSession(ctx, session)
		}
	}()
	respBody, err := readResponseBody(resp, 1)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("non-JSON response from %s", ep)
	}

	if parsed["jsonrpc"] != "2.0" || parsed["id"] != float64(1) || parsed["error"] != nil {
		return nil, fmt.Errorf("invalid MCP initialize response from %s", ep)
	}
	result, ok := parsed["result"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("missing result in initialize response from %s", ep)
	}
	version := strField(result, "protocolVersion")
	si, infoOK := result["serverInfo"].(map[string]interface{})
	caps, capsOK := result["capabilities"].(map[string]interface{})
	if !supportedLegacyVersion(version) || !infoOK || strField(si, "name") == "" ||
		strField(si, "version") == "" || !capsOK {
		return nil, fmt.Errorf("invalid MCP initialize result from %s", ep)
	}

	session.ProtocolVersion = version
	session.ServerInfo = ServerInfo{
		Name:    strField(si, "name"),
		Version: strField(si, "version"),
		Title:   strField(si, "title"),
	}
	session.Capabilities = caps

	notif, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	notifReq, err := c.newRequest(ctx, ep, notif)
	if err != nil {
		return nil, fmt.Errorf("%w: could not build request", errInitializedRejected)
	}
	session.setRequestHeaders(notifReq)
	resp2, err := c.http.Do(notifReq)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", errInitializedRejected, ctx.Err())
		}
		return nil, fmt.Errorf("%w: transport error", errInitializedRejected)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusAccepted {
		return nil, fmt.Errorf("%w: HTTP %d", errInitializedRejected, resp2.StatusCode)
	}

	connected = true
	return session, nil
}

func supportedLegacyVersion(version string) bool {
	switch version {
	case "2025-03-26", "2025-06-18", "2025-11-25":
		return true
	default:
		return false
	}
}

// postLimited sends one request on the session's wire with a response size cap.
func (c *Client) postLimited(ctx context.Context, s *Session, id int, method string,
	params map[string]interface{}, limit int) ([]byte, error) {
	req, err := c.newRPCRequest(ctx, s.Endpoint, id, method, params, s.Modern)
	if err != nil {
		return nil, err
	}
	s.setRequestHeaders(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, s.Endpoint)
	}
	b, err := readResponseBodyLimited(resp, id, limit)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// newRequest builds an HTTP POST with the standard MCP headers.
func (c *Client) newRequest(ctx context.Context, ep string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "batesian/dev (https://github.com/calbebop/batesian)")
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	return req, nil
}

// readBody reads the response body, handling both plain JSON and SSE streams.
// For SSE, it extracts the payload from the first "data:" line.
func readBody(resp *http.Response) ([]byte, error) {
	return readBodyLimited(resp, maxBodyBytes)
}

func readBodyLimited(resp *http.Response, limit int) ([]byte, error) {
	if sse.IsEventStreamContentType(resp.Header.Get("Content-Type")) {
		payload, found, err := sse.FirstMatching(resp.Body, int64(limit), sse.IsJSONRPCResponse)
		if err != nil || !found {
			return nil, err
		}
		return payload, nil
	}
	// Read one byte past the limit so exceeding it is detectable, matching the
	// scan client. A plain LimitReader at the limit returns a truncated body and no
	// error, which reads downstream as malformed JSON from the server rather than a
	// body this client declined to finish reading.
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}
	if len(b) > limit {
		return nil, fmt.Errorf("response body exceeds the %d byte read limit", limit)
	}
	return b, nil
}

func readResponseBody(resp *http.Response, id interface{}) ([]byte, error) {
	return readResponseBodyLimited(resp, id, maxBodyBytes)
}

func readResponseBodyLimited(resp *http.Response, id interface{}, limit int) ([]byte, error) {
	if sse.IsEventStreamContentType(resp.Header.Get("Content-Type")) {
		payload, found, err := sse.FirstMatching(resp.Body, int64(limit), func(data []byte) bool {
			return !json.Valid(data) || sse.IsJSONRPCResponse(data) && responseIDMatches(data, id)
		})
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("no matching MCP response in event stream")
		}
		return payload, nil
	}
	return readBodyLimited(resp, limit)
}

func responseIDMatches(raw []byte, expected interface{}) bool {
	var envelope struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return false
	}
	switch want := expected.(type) {
	case int:
		var got int
		return json.Unmarshal(envelope.ID, &got) == nil && got == want
	case string:
		var got string
		return json.Unmarshal(envelope.ID, &got) == nil && got == want
	default:
		return false
	}
}

// HasCapability returns true if the session's capability map includes the key.
func (s *Session) HasCapability(key string) bool {
	if s.Capabilities == nil {
		return false
	}
	_, ok := s.Capabilities[key]
	return ok
}

func strField(m map[string]interface{}, key string) string {
	v, _ := m[key].(string)
	return v
}

func listResult(raw []byte, id int, modern bool) (map[string]interface{}, error) {
	var envelope map[string]interface{}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	if envelope["jsonrpc"] != "2.0" || envelope["id"] != float64(id) {
		return nil, fmt.Errorf("invalid MCP list response")
	}
	if rpcErr, ok := envelope["error"]; ok {
		detail, _ := rpcErr.(map[string]interface{})
		return nil, fmt.Errorf("MCP list failed: %s", strField(detail, "message"))
	}
	result, ok := envelope["result"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("missing MCP list result")
	}
	if modern && result["resultType"] != "complete" {
		return nil, fmt.Errorf("incomplete modern MCP list result")
	}
	return result, nil
}
