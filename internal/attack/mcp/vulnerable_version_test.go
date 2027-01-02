package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	mcp "github.com/calbebop/batesian/internal/attack/mcp"
)

func vvRC() attack.RuleContext {
	return attack.RuleContext{
		ID:          "mcp-vulnerable-version-001",
		Name:        "MCP Known-Vulnerable Component",
		Severity:    "high",
		Remediation: "Upgrade the component past the patched version.",
	}
}

// vvServer serves an initialize whose serverInfo carries the given name and
// version, verbatim.
func vvServer(name, version string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string      `json:"method"`
			ID     json.Number `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method != "initialize" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]interface{}{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]interface{}{},
				"serverInfo":      map[string]interface{}{"name": name, "version": version},
			},
		})
	}))
}

func runVV(t *testing.T, ts *httptest.Server) ([]attack.Finding, error) {
	t.Helper()
	return mcp.NewVulnerableVersionExecutor(vvRC()).Execute(
		context.Background(), ts.URL, attack.Options{TimeoutSeconds: 5})
}

var vvDecemberGitRefs = map[string]bool{
	"GHSA-3r4g-w7c3-fqrx": true, "GHSA-72h3-v69g-xwxj": true,
	"GHSA-crwj-9h86-9238": true, "GHSA-pjvq-3c9r-6h2q": true,
	"GHSA-xg98-h8vw-5545": true, "GHSA-22r3-h6hh-63g4": true,
	"GHSA-33p6-82cm-6c2c": true, "GHSA-6c7c-7g2v-v7qx": true,
	"GHSA-c3ph-h254-3cg4": true, "GHSA-f3r7-67gq-3pp6": true,
	"GHSA-j4hr-p3xr-v32q": true, "GHSA-jc92-w368-24f3": true,
	"GHSA-m7x8-g56j-mf4q": true, "GHSA-v8h9-x96f-6g9w": true,
	"GHSA-vv37-2wgg-9rq6": true, "GHSA-74v6-p7q4-hj96": true,
	"GHSA-q89q-hqvh-9586": true, "GHSA-6g9w-qjjm-36hh": true,
	"GHSA-9mfh-3wgg-p688": true, "GHSA-p8rj-2xm4-cpcj": true,
}

// TestVV_VulnerableGitFires: the reference git server reports an affected package release.
func TestVV_VulnerableGitFires(t *testing.T) {
	ts := vvServer("mcp-git", "2026.10.19")
	defer ts.Close()

	findings, err := runVV(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 27 {
		t.Fatalf("expected 27 findings, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != "medium" || f.Confidence != attack.RiskIndicator {
		t.Errorf("want medium/RiskIndicator, got %q/%q", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence, "GHSA-w766-5x43-whvw") ||
		!strings.Contains(findings[1].Evidence, "GHSA-6hqx-gqrx-c5r2") {
		t.Errorf("evidence should cite the advisories, got: %q", f.Evidence)
	}
	if f.FingerprintKey != "GHSA-w766-5x43-whvw" || findings[1].FingerprintKey != "GHSA-6hqx-gqrx-c5r2" {
		t.Errorf("advisory fingerprint keys = %q, %q", f.FingerprintKey, findings[1].FingerprintKey)
	}
	if !strings.Contains(f.Remediation, "Only point it at repositories you trust") {
		t.Errorf("missing Git trust-model guidance: %q", f.Remediation)
	}
}

// TestVV_PatchedSilent: same product at the patched version.
func TestVV_PatchedSilent(t *testing.T) {
	ts := vvServer("mcp-git", "2027.1.1")
	defer ts.Close()

	findings, err := runVV(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings at the patched version, got %d: %+v", len(findings), findings)
	}
}

// TestVV_UnknownProductSilent: an unrelated identity matches nothing in the
// closed table.
func TestVV_UnknownProductSilent(t *testing.T) {
	ts := vvServer("my-custom-mcp-server", "1.0.0")
	defer ts.Close()

	findings, err := runVV(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected zero findings for an unknown product, got %d: %+v", len(findings), findings)
	}
}

// TestVV_UnparseableVersionLow: name matches a table entry but the version is
// not parseable, so neither clean nor vulnerable can be claimed - low
// indicator instead of silence.
func TestVV_UnparseableVersionLow(t *testing.T) {
	ts := vvServer("serena", "not-a-version")
	defer ts.Close()

	findings, err := runVV(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != "low" || findings[0].Confidence != attack.RiskIndicator {
		t.Errorf("want low/RiskIndicator for unverifiable version, got %q/%q",
			findings[0].Severity, findings[0].Confidence)
	}
	if findings[0].FingerprintKey != "unverifiable:serena" {
		t.Errorf("unverifiable fingerprint key = %q", findings[0].FingerprintKey)
	}
}

// TestVV_Boundaries: the range edges behave - equal-to-bound is not affected
// under "<", but is under "<=".
func TestVV_Boundaries(t *testing.T) {
	cases := []struct {
		label   string
		product string
		version string
		want    int
	}{
		{"serena at bound excluded", "serena", "1.5.2", 0},
		{"serena just below fires", "serena", "1.5.1", 1},
		{"git at lower bound fires", "mcp-git", "2026.10.10", 27},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			ts := vvServer(tc.product, tc.version)
			defer ts.Close()

			findings, err := runVV(t, ts)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(findings) != tc.want {
				t.Fatalf("version %q: want %d findings, got %d: %+v",
					tc.version, tc.want, len(findings), findings)
			}
		})
	}
}

func TestVV_ExcludedAndPartialIdentities(t *testing.T) {
	for _, tc := range []struct{ name, version string }{
		{"mcp-server-git", "2025.12.17"},
		{"mcp-remote", "0.1.15"},
		{"mcp-atlassian", "0.16.9"},
		{"inspector", "0.14.0"},
		{"mcpjam", "1.4.2"},
		{"custom-mcp-git", "2026.10.19"},
		{"mcp-git-proxy", "2026.10.19"},
		{"custom-serena", "1.5.1"},
		{"mcp-inspector-proxy", "0.14.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := vvServer(tc.name, tc.version)
			defer ts.Close()
			findings, err := runVV(t, ts)
			if err != nil || len(findings) != 0 {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
		})
	}
}

func TestVV_OmitsReportedVersionSuffix(t *testing.T) {
	const private = "private-canary"
	for _, tc := range []struct {
		name, product, version, want string
		count                        int
	}{
		{"build suffix", "mcp-git", "2026.10.19+" + private, "2026.10.19", 27},
		{"prerelease suffix", "serena", "1.5.2-rc." + private, "1.5.2 (prerelease)", 1},
		{"unparseable", "serena", private, "unparseable", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := vvServer(tc.product, tc.version)
			defer ts.Close()
			findings, err := runVV(t, ts)
			if err != nil || len(findings) != tc.count {
				t.Fatalf("findings=%+v err=%v", findings, err)
			}
			report, err := json.Marshal(findings)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(report), private) {
				t.Fatalf("reported version leaked or normalized value missing: %s", report)
			}
			for _, finding := range findings {
				if !strings.Contains(finding.Evidence, tc.want) {
					t.Fatalf("normalized version missing: %s", report)
				}
			}
		})
	}
}

func TestVV_ReferenceServerAdvisoryRanges(t *testing.T) {
	newRefs := map[string]bool{
		"GHSA-rppc-7pwm-qf4p": true, "GHSA-3vc8-qc33-7g2j": true,
		"GHSA-74fx-4rhc-wgcp": true, "GHSA-v9mf-5f74-gfqh": true,
		"GHSA-wvx6-97c6-mr3g": true, "GHSA-xchx-7969-4mm4": true,
		"GHSA-6ffx-f875-85xq": true, "GHSA-72p8-6x4x-6673": true,
		"GHSA-8qfg-5898-h84g": true, "GHSA-669j-gr7x-36h5": true,
		"GHSA-3xw7-4r9f-3qf8": true, "GHSA-8hv3-6wmw-hg7m": true,
		"GHSA-ggc4-rvqq-2xjh": true, "GHSA-m4f6-xq5r-g74q": true,
		"GHSA-hv7x-73r7-c6pf": true, "GHSA-wmqp-mjqx-wrvr": true,
		"GHSA-767g-jfjh-q6cm": true, "GHSA-787h-3pcj-2q7j": true,
	}
	cases := []struct {
		name, version string
		refs          []string
	}{
		{"secure-filesystem-server", "2025.8.20", nil},
		{"secure-filesystem-server", "2025.8.21", nil},
		{"secure-filesystem-server", "2026.8.31", nil},
		{"secure-filesystem-server", "2026.9.1", nil},
		{"secure-filesystem-server", "0.9.0", nil},
		{"secure-filesystem-server", "1.0.0", []string{"GHSA-7rgq-gccq-qphx", "GHSA-hhwq-wxfx-cj7g", "GHSA-4gxg-m5jx-9j57", "GHSA-53mr-w429-c597", "GHSA-p9cv-8g75-4xcg", "GHSA-7m4x-rv66-mxhh", "GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.0.0", []string{"GHSA-7rgq-gccq-qphx", "GHSA-hhwq-wxfx-cj7g", "GHSA-4gxg-m5jx-9j57", "GHSA-53mr-w429-c597", "GHSA-p9cv-8g75-4xcg", "GHSA-7m4x-rv66-mxhh", "GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.0.1-rc.1", []string{"GHSA-7rgq-gccq-qphx", "GHSA-hhwq-wxfx-cj7g", "GHSA-4gxg-m5jx-9j57", "GHSA-53mr-w429-c597", "GHSA-p9cv-8g75-4xcg", "GHSA-7m4x-rv66-mxhh", "GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.0.1", []string{"GHSA-p9cv-8g75-4xcg", "GHSA-7m4x-rv66-mxhh", "GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.1.0", []string{"GHSA-p9cv-8g75-4xcg", "GHSA-7m4x-rv66-mxhh", "GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.3.0-rc.1", []string{"GHSA-p9cv-8g75-4xcg", "GHSA-7m4x-rv66-mxhh", "GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.3.0", []string{"GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.4.0-rc.1", []string{"GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.4.0", []string{"GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.4.1-rc.1", []string{"GHSA-rq2p-q7c4-6g27"}},
		{"secure-filesystem-server", "2.4.1", nil},
		{"memory-server", "0.9.0", nil},
		{"memory-server", "1.0.0", []string{"GHSA-48j5-hj63-c82c"}},
		{"memory-server", "2.2.1", []string{"GHSA-48j5-hj63-c82c"}},
		{"memory-server", "2.2.2-rc.1", []string{"GHSA-48j5-hj63-c82c"}},
		{"memory-server", "2.2.2", nil},
		{"custom-memory-server", "2.2.1", nil},
		{"proxy-secure-filesystem-server", "2.0.0", nil},
		{"mcp-git", "2026.10.9", nil},
		{"mcp-git", "2026.10.10", []string{"GHSA-w766-5x43-whvw", "GHSA-6hqx-gqrx-c5r2", "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-87qg-cmw8-jc5m", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322"}},
		{"mcp-git", "2026.10.19", []string{"GHSA-w766-5x43-whvw", "GHSA-6hqx-gqrx-c5r2", "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-87qg-cmw8-jc5m", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322"}},
		{"MCP-GIT", "2026.10.19", []string{"GHSA-w766-5x43-whvw", "GHSA-6hqx-gqrx-c5r2", "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-87qg-cmw8-jc5m", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322"}},
		{"mcp-git", "2026.10.28-rc.1", []string{"GHSA-w766-5x43-whvw", "GHSA-6hqx-gqrx-c5r2", "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-87qg-cmw8-jc5m", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322"}},
		{"mcp-git", "2026.10.28", []string{"GHSA-6hqx-gqrx-c5r2", "GHSA-q74p-4wrc-q7w6", "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-87qg-cmw8-jc5m", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322"}},
		{"mcp-git", "2026.11.4", []string{"GHSA-6hqx-gqrx-c5r2", "GHSA-q74p-4wrc-q7w6", "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-h2g3-rwxm-xfm3", "GHSA-87qg-cmw8-jc5m", "GHSA-9vjp-x34c-xg6v", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-wvv2-676g-r57j", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322", "GHSA-qf89-h82f-h5r5"}},
		{"mcp-git", "2026.11.11-rc.1", []string{"GHSA-6hqx-gqrx-c5r2", "GHSA-q74p-4wrc-q7w6", "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-h2g3-rwxm-xfm3", "GHSA-87qg-cmw8-jc5m", "GHSA-9vjp-x34c-xg6v", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-wvv2-676g-r57j", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322", "GHSA-qf89-h82f-h5r5"}},
		{"mcp-git", "2026.11.11", []string{"GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-h2g3-rwxm-xfm3", "GHSA-87qg-cmw8-jc5m", "GHSA-9vjp-x34c-xg6v", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-wvv2-676g-r57j", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322", "GHSA-qf89-h82f-h5r5"}},
		{"mcp-git", "2026.11.18-rc.1", []string{"GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-h2g3-rwxm-xfm3", "GHSA-87qg-cmw8-jc5m", "GHSA-9vjp-x34c-xg6v", "GHSA-pm7p-vphh-2cg7", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-wvv2-676g-r57j", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322", "GHSA-qf89-h82f-h5r5"}},
		{"mcp-git", "2026.11.18", []string{"GHSA-9vjp-x34c-xg6v", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-wvv2-676g-r57j", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322", "GHSA-qf89-h82f-h5r5"}},
		{"mcp-git", "2026.11.27-rc.1", []string{"GHSA-9vjp-x34c-xg6v", "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-wvv2-676g-r57j", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322", "GHSA-qf89-h82f-h5r5"}},
		{"mcp-git", "2026.11.27", nil},
		{"custom-mcp-git", "2026.10.19", nil},
		{"mcp-servers/everything", "0.9.0", nil},
		{"mcp-servers/everything", "1.0.0", []string{"GHSA-38j4-j742-j7r3"}},
		{"mcp-servers/everything", "2.3.0", []string{"GHSA-38j4-j742-j7r3"}},
		{"mcp-servers/everything", "2.3.1-rc.1", []string{"GHSA-38j4-j742-j7r3"}},
		{"mcp-servers/everything", "2.3.1", nil},
		{"mcp-servers/everything", "2026.1.13", nil},
		{"mcp-servers/everything", "2026.1.14", []string{"GHSA-38j4-j742-j7r3"}},
		{"mcp-servers/everything", "2026.8.31", []string{"GHSA-38j4-j742-j7r3"}},
		{"mcp-servers/everything", "2026.9.1", nil},
		{"custom-mcp-servers/everything", "2.3.0", nil},
		{"mcp-fetch", "0.6.0", nil},
		{"mcp-fetch", "0.6.1", nil},
		{"mcp-fetch", "2026.10.9", nil},
		{"mcp-fetch", "2026.10.10", []string{"GHSA-v38p-wf49-hx2j", "GHSA-3jqg-r5pp-rmp2", "GHSA-66qx-2266-pmj6", "GHSA-3rxj-6jhw-qfv7", "GHSA-f9hh-cmx9-2f23", "GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.10.19", []string{"GHSA-v38p-wf49-hx2j", "GHSA-3jqg-r5pp-rmp2", "GHSA-66qx-2266-pmj6", "GHSA-3rxj-6jhw-qfv7", "GHSA-f9hh-cmx9-2f23", "GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.10.20", []string{"GHSA-3rxj-6jhw-qfv7", "GHSA-f9hh-cmx9-2f23", "GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.10.24", []string{"GHSA-3rxj-6jhw-qfv7", "GHSA-f9hh-cmx9-2f23", "GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.11.11-rc.1", []string{"GHSA-3rxj-6jhw-qfv7", "GHSA-f9hh-cmx9-2f23", "GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.11.11", []string{"GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.11.18", []string{"GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.11.27-rc.1", []string{"GHSA-g7v6-hfx3-8rv6"}},
		{"mcp-fetch", "2026.11.27", nil},
		{"custom-mcp-fetch", "2026.10.19", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/"+tc.version, func(t *testing.T) {
			ts := vvServer(tc.name, tc.version)
			defer ts.Close()
			findings, err := runVV(t, ts)
			if err != nil {
				t.Fatalf("findings=%+v err=%v, want %v", findings, err, tc.refs)
			}
			var priorFindings []attack.Finding
			for _, finding := range findings {
				if !newRefs[finding.FingerprintKey] && !vvDecemberGitRefs[finding.FingerprintKey] {
					priorFindings = append(priorFindings, finding)
				}
			}
			findings = priorFindings
			if len(findings) != len(tc.refs) {
				t.Fatalf("findings=%+v err=%v, want %v", findings, err, tc.refs)
			}
			for i, ref := range tc.refs {
				if !strings.Contains(findings[i].Evidence, ref) || findings[i].Confidence != attack.RiskIndicator {
					t.Fatalf("finding[%d]=%+v, want %s indicator", i, findings[i], ref)
				}
				if strings.HasPrefix(ref, "GHSA-") {
					severity := "medium"
					fixed := "2026.10.24"
					switch ref {
					case "GHSA-p9cv-8g75-4xcg", "GHSA-7m4x-rv66-mxhh":
						fixed = "2.3.0"
					case "GHSA-rq2p-q7c4-6g27":
						fixed = "2.4.0"
						if tc.version == "2.4.0" || tc.version == "2.4.1-rc.1" {
							fixed = "2.4.1"
						}
					case "GHSA-48j5-hj63-c82c":
						fixed = "2.2.2"
					case "GHSA-38j4-j742-j7r3":
						fixed = "2.3.1"
					case "GHSA-6hqx-gqrx-c5r2", "GHSA-q74p-4wrc-q7w6", "GHSA-3rxj-6jhw-qfv7", "GHSA-f9hh-cmx9-2f23":
						fixed = "2026.11.11"
					case "GHSA-r2q8-f657-4r56", "GHSA-8wv7-r664-7594", "GHSA-h2g3-rwxm-xfm3", "GHSA-87qg-cmw8-jc5m", "GHSA-9vjp-x34c-xg6v", "GHSA-pm7p-vphh-2cg7":
						fixed = "2026.11.18"
						if ref == "GHSA-9vjp-x34c-xg6v" && (tc.version == "2026.11.18" || tc.version == "2026.11.27-rc.1") {
							fixed = "2026.11.27"
						}
					case "GHSA-6663-fm5v-gqm5", "GHSA-3whj-m8jj-x97q", "GHSA-wvv2-676g-r57j", "GHSA-f33v-89w7-f9vc", "GHSA-5pwg-5xfw-x322", "GHSA-qf89-h82f-h5r5", "GHSA-g7v6-hfx3-8rv6":
						fixed = "2026.11.27"
					default:
						if tc.name == "secure-filesystem-server" {
							fixed = "2.0.1"
						}
						if strings.EqualFold(tc.name, "mcp-git") {
							fixed = "2026.10.28"
						}
					}
					if ref == "GHSA-3jqg-r5pp-rmp2" || ref == "GHSA-66qx-2266-pmj6" ||
						ref == "GHSA-hhwq-wxfx-cj7g" || ref == "GHSA-53mr-w429-c597" ||
						ref == "GHSA-p9cv-8g75-4xcg" || ref == "GHSA-7m4x-rv66-mxhh" ||
						ref == "GHSA-3rxj-6jhw-qfv7" || ref == "GHSA-f9hh-cmx9-2f23" ||
						ref == "GHSA-rq2p-q7c4-6g27" || ref == "GHSA-38j4-j742-j7r3" ||
						ref == "GHSA-48j5-hj63-c82c" || ref == "GHSA-5pwg-5xfw-x322" ||
						ref == "GHSA-qf89-h82f-h5r5" || ref == "GHSA-g7v6-hfx3-8rv6" {
						severity = "low"
					}
					if findings[i].Severity != severity || !strings.Contains(findings[i].Remediation, fixed) {
						t.Fatalf("finding[%d]=%+v, want %s severity and %s fix", i, findings[i], severity, fixed)
					}
					if ref == "GHSA-q74p-4wrc-q7w6" && !strings.Contains(findings[i].Remediation, "Windows") {
						t.Fatalf("confinement finding omits the Windows limitation: %+v", findings[i])
					}
					if ref == "GHSA-rq2p-q7c4-6g27" && fixed == "2.4.1" && !strings.Contains(findings[i].Remediation, "only on Windows") {
						t.Fatalf("filesystem follow-on finding omits its Windows condition: %+v", findings[i])
					}
				}
			}
		})
	}
}

func TestVV_UnrecognizedVersionSuffixIsUnverifiable(t *testing.T) {
	ts := vvServer("secure-filesystem-server", "2.0.1rc1")
	defer ts.Close()
	findings, err := runVV(t, ts)
	if err != nil || len(findings) != 1 || findings[0].Severity != "low" ||
		strings.Count(findings[0].Evidence, "GHSA-") != 13 ||
		!strings.Contains(findings[0].Evidence, "GHSA-rq2p-q7c4-6g27") {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestVV_DecemberAdvisoryRanges(t *testing.T) {
	for _, tc := range []struct {
		name, version, advisory, fixed string
		want                           bool
	}{
		{"mcp-git", "2026.11.3", "GHSA-3vc8-qc33-7g2j", "2026.12.18", false},
		{"mcp-git", "2026.11.4", "GHSA-3vc8-qc33-7g2j", "2026.12.18", true},
		{"mcp-git", "2026.11.27", "GHSA-3vc8-qc33-7g2j", "2026.12.18", true},
		{"mcp-git", "2026.12.18-rc.1", "GHSA-3vc8-qc33-7g2j", "2026.12.18", true},
		{"mcp-git", "2026.12.18", "GHSA-3vc8-qc33-7g2j", "2026.12.18", false},
		{"secure-filesystem-server", "2025.7.1", "GHSA-rppc-7pwm-qf4p", "2.5.0", false},
		{"secure-filesystem-server", "2025.7.29", "GHSA-rppc-7pwm-qf4p", "2.5.0", true},
		{"secure-filesystem-server", "2026.8.31", "GHSA-rppc-7pwm-qf4p", "2.5.0", true},
		{"secure-filesystem-server", "2026.9.1", "GHSA-rppc-7pwm-qf4p", "2.5.0", false},
		{"secure-filesystem-server", "2.4.3", "GHSA-rppc-7pwm-qf4p", "2.5.0", true},
		{"secure-filesystem-server", "2.5.0-rc.1", "GHSA-rppc-7pwm-qf4p", "2.5.0", true},
		{"secure-filesystem-server", "2.5.0", "GHSA-rppc-7pwm-qf4p", "2.5.0", false},
	} {
		t.Run(tc.name+"/"+tc.version, func(t *testing.T) {
			ts := vvServer(tc.name, tc.version)
			defer ts.Close()
			findings, err := runVV(t, ts)
			if err != nil {
				t.Fatal(err)
			}
			matched := false
			for _, finding := range findings {
				if finding.FingerprintKey != tc.advisory {
					continue
				}
				matched = true
				if finding.Severity != "low" || finding.Confidence != attack.RiskIndicator ||
					!strings.Contains(finding.Remediation, tc.fixed) {
					t.Fatalf("unexpected advisory finding: %+v", finding)
				}
			}
			if matched != tc.want {
				t.Fatalf("advisory match=%v, want %v: %+v", matched, tc.want, findings)
			}
		})
	}
}

func TestVV_JanuaryAdvisoryRanges(t *testing.T) {
	for _, tc := range []struct {
		name, version, advisory, severity, fixed, note string
		want                                           bool
	}{
		{"mcp-git", "2026.10.9", "GHSA-wmqp-mjqx-wrvr", "", "", "", false},
		{"mcp-git", "2026.10.10", "GHSA-wmqp-mjqx-wrvr", "medium", "2026.12.25", "partial clone", true},
		{"mcp-git", "2026.12.18", "GHSA-wmqp-mjqx-wrvr", "medium", "2026.12.25", "partial clone", true},
		{"mcp-git", "2026.12.25-rc.1", "GHSA-wmqp-mjqx-wrvr", "", "", "", false},
		{"mcp-git", "2026.12.25", "GHSA-wmqp-mjqx-wrvr", "", "", "", false},
		{"mcp-git", "2026.10.9", "GHSA-767g-jfjh-q6cm", "", "", "", false},
		{"mcp-git", "2026.10.10", "GHSA-767g-jfjh-q6cm", "low", "2027.1.1", "remote-helper", true},
		{"mcp-git", "2026.12.25", "GHSA-767g-jfjh-q6cm", "low", "2027.1.1", "remote-helper", true},
		{"mcp-git", "2027.1.1-rc.1", "GHSA-767g-jfjh-q6cm", "", "", "", false},
		{"mcp-git", "2027.1.1", "GHSA-767g-jfjh-q6cm", "", "", "", false},
		{"mcp-fetch", "2026.10.9", "GHSA-787h-3pcj-2q7j", "", "", "", false},
		{"mcp-fetch", "2026.10.10", "GHSA-787h-3pcj-2q7j", "low", "2027.1.1", "Windows-backed origin", true},
		{"mcp-fetch", "2026.12.25", "GHSA-787h-3pcj-2q7j", "low", "2027.1.1", "Windows-backed origin", true},
		{"mcp-fetch", "2027.1.1-rc.1", "GHSA-787h-3pcj-2q7j", "", "", "", false},
		{"mcp-fetch", "2027.1.1", "GHSA-787h-3pcj-2q7j", "", "", "", false},
	} {
		t.Run(tc.advisory+"/"+tc.version, func(t *testing.T) {
			ts := vvServer(tc.name, tc.version)
			defer ts.Close()
			findings, err := runVV(t, ts)
			if err != nil {
				t.Fatal(err)
			}
			matches := 0
			for _, finding := range findings {
				if finding.FingerprintKey != tc.advisory {
					continue
				}
				matches++
				if finding.Severity != tc.severity || finding.Confidence != attack.RiskIndicator ||
					!strings.Contains(finding.Remediation, tc.fixed+" or later") ||
					!strings.Contains(finding.Remediation, tc.note) {
					t.Fatalf("unexpected advisory finding: %+v", finding)
				}
			}
			if matches > 1 || (matches == 1) != tc.want {
				t.Fatalf("got %d matches, want match=%v: %+v", matches, tc.want, findings)
			}
		})
	}
}

func TestVV_DecemberGitAdvisoryRanges(t *testing.T) {
	cases := []struct {
		ref, first, last, after, before, severity, note string
	}{
		{"GHSA-3r4g-w7c3-fqrx", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-72h3-v69g-xwxj", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-crwj-9h86-9238", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-pjvq-3c9r-6h2q", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-xg98-h8vw-5545", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-22r3-h6hh-63g4", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-33p6-82cm-6c2c", "2026.11.27", "2026.11.27", "2026.12.5", "2026.11.18", "medium", ""},
		{"GHSA-6c7c-7g2v-v7qx", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-c3ph-h254-3cg4", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-f3r7-67gq-3pp6", "2026.11.27", "2026.11.27", "2026.12.5", "2026.11.18", "medium", ""},
		{"GHSA-j4hr-p3xr-v32q", "2026.10.10", "2026.11.27", "2026.12.5-rc.1", "2026.10.9", "medium", "Git 2.54"},
		{"GHSA-jc92-w368-24f3", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-m7x8-g56j-mf4q", "2026.11.27", "2026.11.27", "2026.12.5", "2026.11.18", "medium", "hard-linked reflog"},
		{"GHSA-v8h9-x96f-6g9w", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-vv37-2wgg-9rq6", "2026.10.10", "2026.11.27", "2026.12.5-rc.1", "2026.10.9", "medium", ""},
		{"GHSA-74v6-p7q4-hj96", "2026.10.10", "2026.11.27", "2026.12.5-rc.1", "2026.10.9", "medium", "concurrent rewrite"},
		{"GHSA-q89q-hqvh-9586", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "medium", ""},
		{"GHSA-6g9w-qjjm-36hh", "2026.10.28", "2026.12.5-rc.1", "2026.12.5", "2026.10.19", "low", ""},
		{"GHSA-9mfh-3wgg-p688", "2026.10.10", "2026.12.5-rc.1", "2026.12.5", "2026.10.9", "low", "forged tree path"},
		{"GHSA-p8rj-2xm4-cpcj", "2026.11.4", "2026.12.5-rc.1", "2026.12.5", "2026.10.28", "low", "submodule"},
	}
	seenRefs := map[string]bool{}
	for _, tc := range cases {
		if !vvDecemberGitRefs[tc.ref] || seenRefs[tc.ref] {
			t.Fatalf("unexpected or duplicate advisory: %s", tc.ref)
		}
		seenRefs[tc.ref] = true
		for _, point := range []struct {
			version string
			want    bool
		}{
			{tc.before, false}, {tc.first, true}, {tc.last, true}, {tc.after, false},
		} {
			t.Run(tc.ref+"/"+point.version, func(t *testing.T) {
				ts := vvServer("mcp-git", point.version)
				defer ts.Close()
				findings, err := runVV(t, ts)
				if err != nil {
					t.Fatal(err)
				}
				matches := 0
				for _, finding := range findings {
					if finding.FingerprintKey != tc.ref {
						continue
					}
					matches++
					if finding.Severity != tc.severity || finding.Confidence != attack.RiskIndicator ||
						!strings.Contains(finding.Remediation, "2026.12.5") ||
						!strings.Contains(finding.Remediation, "Only point it at repositories you trust") ||
						!strings.Contains(finding.Remediation, tc.note) {
						t.Fatalf("unexpected advisory finding: %+v", finding)
					}
				}
				if (matches == 1) != point.want || matches > 1 {
					t.Fatalf("%s: got %d findings, want match=%v", point.version, matches, point.want)
				}
			})
		}
	}
	if len(seenRefs) != len(vvDecemberGitRefs) {
		t.Fatalf("tested %d of %d advisories", len(seenRefs), len(vvDecemberGitRefs))
	}
}

func TestVV_GitTrustModelGuidance(t *testing.T) {
	for _, tc := range []struct {
		version string
		count   int
	}{
		{"2026.11.27", 1},
		{"2026.12.11", 1},
		{"unknown", 1},
		{"2026.12.18", 0},
	} {
		t.Run(tc.version, func(t *testing.T) {
			ts := vvServer("mcp-git", tc.version)
			defer ts.Close()
			findings, err := runVV(t, ts)
			if err != nil {
				t.Fatal(err)
			}
			matched := 0
			for _, finding := range findings {
				if finding.FingerprintKey == "GHSA-3vc8-qc33-7g2j" || finding.FingerprintKey == "unverifiable:mcp-git" {
					matched++
					if !strings.Contains(finding.Remediation, "Only point it at repositories you trust") {
						t.Fatalf("missing trust-model guidance: %+v", finding)
					}
				}
				if vvDecemberGitRefs[finding.FingerprintKey] && tc.version == "2026.12.11" {
					t.Fatalf("December 5 advisory matched 2026.12.11: %+v", finding)
				}
			}
			if matched != tc.count {
				t.Fatalf("matched %d, want %d: %+v", matched, tc.count, findings)
			}
			if (tc.version == "2026.12.11" && len(findings) != 3) ||
				(tc.version == "2026.12.18" && len(findings) != 2) {
				t.Fatalf("unexpected trust-model boundary findings: %+v", findings)
			}
		})
	}
}

func TestVV_DecemberReferenceServerAdvisories(t *testing.T) {
	newRefs := map[string]bool{
		"GHSA-74fx-4rhc-wgcp": true, "GHSA-v9mf-5f74-gfqh": true,
		"GHSA-wvx6-97c6-mr3g": true, "GHSA-xchx-7969-4mm4": true,
		"GHSA-6ffx-f875-85xq": true, "GHSA-72p8-6x4x-6673": true,
		"GHSA-8qfg-5898-h84g": true, "GHSA-669j-gr7x-36h5": true,
		"GHSA-3xw7-4r9f-3qf8": true, "GHSA-8hv3-6wmw-hg7m": true,
		"GHSA-ggc4-rvqq-2xjh": true, "GHSA-m4f6-xq5r-g74q": true,
		"GHSA-hv7x-73r7-c6pf": true,
	}
	severities := map[string]string{
		"GHSA-74fx-4rhc-wgcp": "high", "GHSA-v9mf-5f74-gfqh": "medium",
		"GHSA-wvx6-97c6-mr3g": "medium", "GHSA-xchx-7969-4mm4": "medium",
		"GHSA-6ffx-f875-85xq": "low", "GHSA-72p8-6x4x-6673": "medium",
		"GHSA-8qfg-5898-h84g": "low", "GHSA-669j-gr7x-36h5": "medium",
		"GHSA-3xw7-4r9f-3qf8": "medium", "GHSA-8hv3-6wmw-hg7m": "medium",
		"GHSA-ggc4-rvqq-2xjh": "low", "GHSA-m4f6-xq5r-g74q": "low",
		"GHSA-hv7x-73r7-c6pf": "low",
	}
	for _, tc := range []struct {
		name, version string
		fixed         map[string]string
	}{
		{"secure-filesystem-server", "2.2.3", map[string]string{
			"GHSA-v9mf-5f74-gfqh": "2.4.2", "GHSA-6ffx-f875-85xq": "2.4.2",
		}},
		{"secure-filesystem-server", "2.3.0", map[string]string{
			"GHSA-74fx-4rhc-wgcp": "2.4.2", "GHSA-v9mf-5f74-gfqh": "2.4.2",
			"GHSA-wvx6-97c6-mr3g": "2.4.2", "GHSA-xchx-7969-4mm4": "2.4.2",
			"GHSA-6ffx-f875-85xq": "2.4.2",
		}},
		{"secure-filesystem-server", "2.4.2", map[string]string{
			"GHSA-xchx-7969-4mm4": "2.4.3",
		}},
		{"secure-filesystem-server", "2.4.3", nil},
		{"memory-server", "2.2.2", map[string]string{
			"GHSA-72p8-6x4x-6673": "2.2.3", "GHSA-8qfg-5898-h84g": "2.2.3",
		}},
		{"memory-server", "2.2.3", nil},
		{"mcp-servers/everything", "2.4.0", map[string]string{
			"GHSA-669j-gr7x-36h5": "2.4.1",
		}},
		{"mcp-servers/everything", "2.4.1", nil},
		{"mcp-fetch", "2026.12.4", map[string]string{
			"GHSA-3xw7-4r9f-3qf8": "2026.12.5", "GHSA-8hv3-6wmw-hg7m": "2026.12.5",
			"GHSA-ggc4-rvqq-2xjh": "2026.12.5", "GHSA-m4f6-xq5r-g74q": "2026.12.5",
			"GHSA-hv7x-73r7-c6pf": "2026.12.11",
		}},
		{"mcp-fetch", "2026.12.5", map[string]string{
			"GHSA-3xw7-4r9f-3qf8": "2026.12.11", "GHSA-hv7x-73r7-c6pf": "2026.12.11",
		}},
		{"mcp-fetch", "2026.12.11", nil},
	} {
		t.Run(tc.name+"/"+tc.version, func(t *testing.T) {
			ts := vvServer(tc.name, tc.version)
			defer ts.Close()
			findings, err := runVV(t, ts)
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, finding := range findings {
				ref := finding.FingerprintKey
				if !newRefs[ref] {
					continue
				}
				fixed, wanted := tc.fixed[ref]
				severity := severities[ref]
				if ref == "GHSA-3xw7-4r9f-3qf8" && tc.version == "2026.12.5" {
					severity = "low"
				}
				if !wanted || seen[ref] || finding.Confidence != attack.RiskIndicator ||
					finding.Severity != severity ||
					!strings.Contains(finding.Remediation, fixed) {
					t.Fatalf("unexpected advisory finding: %+v", finding)
				}
				if ref == "GHSA-xchx-7969-4mm4" && !strings.Contains(finding.Remediation, "--read-only-dir") {
					t.Fatalf("missing read-only condition: %+v", finding)
				}
				seen[ref] = true
			}
			if len(seen) != len(tc.fixed) {
				t.Fatalf("matched %v, want %v", seen, tc.fixed)
			}
		})
	}
}

func TestVV_StaticFilesystemVersionIsUnmapped(t *testing.T) {
	ts := vvServer("secure-filesystem-server", "0.2.0")
	defer ts.Close()
	findings, err := runVV(t, ts)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	finding := findings[0]
	if finding.FingerprintKey != "unmapped:secure-filesystem-server" ||
		finding.Severity != "low" || finding.Confidence != attack.RiskIndicator ||
		!strings.Contains(finding.Remediation, "2.5.0") ||
		strings.Contains(finding.Description, "falls inside") {
		t.Fatalf("static version should be an inventory lead, not a vulnerability match: %+v", finding)
	}
}

func TestVV_UnparseableGitVersionReportsOnce(t *testing.T) {
	ts := vvServer("mcp-git", "unknown")
	defer ts.Close()
	findings, err := runVV(t, ts)
	if err != nil || len(findings) != 1 || findings[0].Severity != "low" ||
		strings.Count(findings[0].Evidence, "GHSA-") != 38 ||
		!strings.Contains(findings[0].Evidence, "GHSA-9vjp-x34c-xg6v") {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestVV_EverythingUnparseableVersionReportsOnce(t *testing.T) {
	ts := vvServer("mcp-servers/everything", "unknown")
	defer ts.Close()
	findings, err := runVV(t, ts)
	if err != nil || len(findings) != 1 || findings[0].Severity != "low" ||
		!strings.Contains(findings[0].Evidence, "GHSA-38j4-j742-j7r3") {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

// TestVV_ModernWireMeta: on the modern wire the identity travels under
// result._meta rather than result.serverInfo; the extractor reads both.
func TestVV_ModernWireMeta(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string      `json:"method"`
			ID     interface{} `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "initialize" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]interface{}{
				// A modern discover result must advertise the revision to be
				// taken as a modern wire at all.
				"supportedVersions": []string{"2026-07-28"},
				"_meta": map[string]interface{}{
					"io.modelcontextprotocol/serverInfo": map[string]interface{}{
						"name": "serena", "version": "1.5.1",
					},
				},
			},
		})
	}))
	defer ts.Close()

	findings, err := runVV(t, ts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding from _meta identity, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Evidence, "CVE-2026-49471") {
		t.Errorf("evidence should cite the Serena advisory, got: %q", findings[0].Evidence)
	}
}

func TestVV_UsesSuppliedTokenForReadOnlyInventory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modern bool
	}{
		{name: "legacy"},
		{name: "modern", modern: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer inventory-token" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				var req struct {
					Method string      `json:"method"`
					ID     interface{} `json:"id"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				switch req.Method {
				case "initialize":
					if tc.modern {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": req.ID,
						"result": map[string]interface{}{
							"protocolVersion": "2025-06-18",
							"serverInfo":      map[string]interface{}{"name": "mcp-git", "version": "2026.10.19"},
							"capabilities":    map[string]interface{}{},
						},
					})
				case "notifications/initialized":
					w.WriteHeader(http.StatusAccepted)
				case "server/discover":
					if !tc.modern {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": req.ID,
						"result": map[string]interface{}{
							"supportedVersions": []string{"2026-07-28"},
							"_meta": map[string]interface{}{
								"io.modelcontextprotocol/serverInfo": map[string]interface{}{
									"name": "mcp-git", "version": "2026.10.19",
								},
							},
						},
					})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer ts.Close()
			exec := mcp.NewVulnerableVersionExecutor(vvRC())
			findings, err := exec.Execute(t.Context(), ts.URL, attack.Options{TimeoutSeconds: 5, Token: "inventory-token"})
			if err != nil || len(findings) != 27 {
				t.Fatalf("authenticated inventory: findings=%+v err=%v", findings, err)
			}
			for _, finding := range findings {
				if finding.Confidence != attack.RiskIndicator {
					t.Fatalf("authenticated inventory: unexpected confidence in %+v", finding)
				}
			}
			findings, err = exec.Execute(t.Context(), ts.URL, attack.Options{TimeoutSeconds: 5})
			if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("anonymous inventory should be incomplete: findings=%+v err=%v", findings, err)
			}
		})
	}
}
