package a2a

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
)

func TestCursorWalkCumulativeByteBudget(t *testing.T) {
	first := `{"tasks":[],"nextPageToken":"next"}`
	second := `{"tasks":[],"nextPageToken":""}`
	for _, rest := range []bool{false, true} {
		name := "jsonrpc"
		if rest {
			name = "rest"
		}
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				token, requestID := r.URL.Query().Get("pageToken"), ""
				if !rest {
					var req struct {
						ID     string `json:"id"`
						Params struct {
							PageToken string `json:"pageToken"`
						} `json:"params"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Errorf("decode request: %v", err)
						return
					}
					token, requestID = req.Params.PageToken, req.ID
				}
				body := first
				if token == "next" {
					body = second
				}
				if !rest {
					body = fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"result":%s}`, requestID, body)
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			pageBytes := func(page int, body string) int {
				if rest {
					return len(body)
				}
				id := fmt.Sprintf("batesian-cursor-budget-%d", page)
				return len(fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"result":%s}`, id, body))
			}
			client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
			wire := cursorWire{endpoint: srv.URL, version: "1.0", rest: rest}
			bytes := pageBytes(1, first) + pageBytes(2, second)
			limited := listBudget{maxBytes: bytes - 1, maxItems: 10}
			walk := wire.walkBudget(t.Context(), client, attack.Principal{}, "task", "marker", "", "budget", &limited)
			if walk.complete || walk.pages != 1 {
				t.Fatalf("over-budget walk = %+v, want one incomplete page", walk)
			}
			allowed := listBudget{maxBytes: bytes, maxItems: 10}
			walk = wire.walkBudget(t.Context(), client, attack.Principal{}, "task", "marker", "", "budget", &allowed)
			if !walk.complete || walk.pages != 2 || requests.Load() != 4 {
				t.Fatalf("within-budget walk = %+v, requests = %d", walk, requests.Load())
			}
		})
	}
}

func TestCursorReadResponseLimit(t *testing.T) {
	const marker = "private marker"
	small := `{"id":"task","status":{"state":"TASK_STATE_COMPLETED"},"history":[{"parts":[{"text":"` + marker + `"}]}]}`
	large := strings.TrimSuffix(small, "}") + `,"padding":"` + strings.Repeat("x", listMaxBytes) + `"}`
	var oversized atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := small
		if oversized.Load() {
			body = large
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	client := attack.NewUnauthHTTPClient(attack.Options{TimeoutSeconds: 5}, attack.NewVars(srv.URL, ""))
	wire := cursorWire{endpoint: srv.URL + "/tasks", version: "1.0", rest: true}
	if got := wire.read(t.Context(), client, attack.Principal{}, "task", marker, "read"); got != cursorReadMarked {
		t.Fatalf("within-limit read = %v, want marked", got)
	}
	oversized.Store(true)
	if got := wire.read(t.Context(), client, attack.Principal{}, "task", marker, "read"); got != cursorReadUnknown {
		t.Fatalf("oversized read = %v, want unknown", got)
	}
}
