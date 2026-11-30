package a2a_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/attack/a2a"
)

func TestCardReportsRedactTargetQuery(t *testing.T) {
	const secret = "route-query-canary"
	trustServer := cardServer(unsignedCard(), unsignedCard(), "")
	defer trustServer.Close()

	jwsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/agent-card.json" {
			if got := r.URL.Query().Get("token"); got != secret {
				t.Errorf("JWS card request lost query: %q", got)
			}
			writeJSON(w, map[string]any{"name": "agent", "supportsAuthenticatedExtendedCard": true})
			return
		}
		http.NotFound(w, r)
	}))
	defer jwsServer.Close()

	extServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if got := r.URL.Query().Get("token"); got != secret {
			t.Errorf("extended card request lost query: %q", got)
		}
		writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": readBody(r)["id"], "result": extendedCard()})
	}))
	defer extServer.Close()

	for _, tc := range []struct {
		name string
		base string
		exec attack.Executor
	}{
		{"card trust", trustServer.URL, a2a.NewCardTrustExecutor(testRuleCtx())},
		{"JWS metadata", jwsServer.URL, a2a.NewJWSAlgConfExecutor(testRuleCtx())},
		{"extended card", extServer.URL, a2a.NewExtCardExecutor(testRuleCtx())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := tc.exec.Execute(context.Background(), tc.base+"?token="+secret, testOpts())
			if err != nil || len(findings) == 0 {
				t.Fatalf("findings = %+v, error = %v", findings, err)
			}
			for _, finding := range findings {
				if strings.Contains(fmt.Sprint(finding), secret) || !strings.Contains(finding.TargetURL, "REDACTED") {
					t.Fatalf("route query leaked into finding: %+v", finding)
				}
			}
		})
	}
}

func TestCardReadErrorsRedactTargetQuery(t *testing.T) {
	const secret = "route-query-canary"
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	for _, exec := range []attack.Executor{
		a2a.NewCardTrustExecutor(testRuleCtx()),
		a2a.NewJWSAlgConfExecutor(testRuleCtx()),
	} {
		_, err := exec.Execute(context.Background(), server.URL+"?token="+secret, testOpts())
		if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "REDACTED") {
			t.Fatalf("card read error exposed route query: %v", err)
		}
	}
}
