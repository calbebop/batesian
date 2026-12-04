package mcp_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/calbebop/batesian/internal/attack"
)

type headerExpansionMode struct {
	missingMethod  bool
	missingVersion bool
	legacy         bool
	encodedName    string
}

func headerExpansionServer(t *testing.T, mode headerExpansionMode) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     interface{}            `json:"id"`
			Method string                 `json:"method"`
			Params map[string]interface{} `json:"params"`
		}
		if json.NewDecoder(r.Body).Decode(&call) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		writeError := func(status, code int, message string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": call.ID,
				"error": map[string]interface{}{"code": code, "message": message},
			})
		}
		writeResult := func(result map[string]interface{}) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0", "id": call.ID, "result": result,
			})
		}
		if call.Method == "initialize" {
			if !mode.legacy {
				writeError(http.StatusBadRequest, -32022, "UnsupportedProtocolVersion")
				return
			}
			writeResult(map[string]interface{}{
				"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo": map[string]interface{}{"name": "header-fixture", "version": "1"},
			})
			return
		}
		if call.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		version := r.Header.Get("MCP-Protocol-Version")
		validVersion := version == "2026-07-28" || version == "" && mode.missingVersion
		if !validVersion {
			writeError(http.StatusBadRequest, -32020, "HeaderMismatch: version")
			return
		}
		methodHeader := r.Header.Get("Mcp-Method")
		validMethod := methodHeader == call.Method ||
			methodHeader == "" && mode.missingMethod && call.Method == "tools/list"
		if !validMethod {
			writeError(http.StatusBadRequest, -32020, "HeaderMismatch: method")
			return
		}
		switch call.Method {
		case "server/discover":
			caps := map[string]interface{}{"tools": map[string]interface{}{}}
			if mode.encodedName != "" {
				caps["prompts"] = map[string]interface{}{}
			}
			writeResult(map[string]interface{}{
				"resultType": "complete", "supportedVersions": []string{"2026-07-28"}, "capabilities": caps,
			})
		case "tools/list":
			writeResult(map[string]interface{}{"resultType": "complete", "tools": []interface{}{}})
		case "prompts/get":
			subject, _ := call.Params["name"].(string)
			header := r.Header.Get("Mcp-Name")
			decoded, valid := decodedHeaderName(header)
			if mode.encodedName == "no-control" && strings.HasSuffix(subject, "-é") && valid && decoded == subject {
				writeError(http.StatusBadRequest, -32020, "HeaderMismatch: unsupported encoded name")
				return
			}
			if header == "" || (mode.encodedName != "ignore-malformed" || valid) && (!valid || decoded != subject) {
				writeError(http.StatusBadRequest, -32020, "HeaderMismatch: name")
				return
			}
			writeError(http.StatusOK, -32002, "Prompt not found: "+subject)
		default:
			writeError(http.StatusNotFound, -32601, "Method not found")
		}
	}))
}

func decodedHeaderName(value string) (string, bool) {
	if strings.HasPrefix(value, "=?base64?") && strings.HasSuffix(value, "?=") {
		encoded := strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?=")
		bytes, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || !utf8.Valid(bytes) {
			return "", false
		}
		return string(bytes), true
	}
	return value, true
}

func TestSplit_MissingMethodIndependentOfMismatch(t *testing.T) {
	srv := headerExpansionServer(t, headerExpansionMode{missingMethod: true})
	defer srv.Close()
	findings, err := runSplitRule(t, srv)
	if err != nil || len(findings) != 1 || findings[0].FingerprintKey != "missing:mcp-method" {
		t.Fatalf("missing method should be detected after a rejected mismatch: findings=%+v err=%v", findings, err)
	}
}

func TestSplit_MissingVersionModernOnly(t *testing.T) {
	srv := headerExpansionServer(t, headerExpansionMode{missingVersion: true})
	defer srv.Close()
	findings, err := runSplitRule(t, srv)
	if err != nil || len(findings) != 1 || findings[0].FingerprintKey != "missing:mcp-protocol-version" {
		t.Fatalf("missing version on a modern-only endpoint: findings=%+v err=%v", findings, err)
	}
}

func TestSplit_MissingVersionDualWireIsInconclusive(t *testing.T) {
	srv := headerExpansionServer(t, headerExpansionMode{missingVersion: true, legacy: true})
	defer srv.Close()
	findings, err := runSplitRule(t, srv)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || !strings.Contains(err.Error(), "legacy wire") {
		t.Fatalf("missing version may select the legacy wire: findings=%+v err=%v", findings, err)
	}
}

func TestSplit_MalformedEncodedName(t *testing.T) {
	for _, tc := range []struct {
		mode         string
		wantFinding  bool
		inconclusive bool
	}{
		{mode: "strict"},
		{mode: "ignore-malformed", wantFinding: true},
		{mode: "no-control", inconclusive: true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			srv := headerExpansionServer(t, headerExpansionMode{encodedName: tc.mode})
			defer srv.Close()
			findings, err := runSplitRule(t, srv)
			if (len(findings) == 1) != tc.wantFinding || errors.Is(err, attack.ErrInconclusive) != tc.inconclusive ||
				(!tc.inconclusive && err != nil) {
				t.Fatalf("encoded name check: findings=%+v err=%v", findings, err)
			}
			if tc.wantFinding && findings[0].FingerprintKey != "name:malformed-encoding:prompts/get" {
				t.Fatalf("unexpected finding: %+v", findings[0])
			}
		})
	}
}
