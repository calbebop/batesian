package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var listCases = []struct {
	method string
	id     int
	key    string
	item   map[string]interface{}
	call   func(*Client, *Session) (int, error)
}{
	{"tools/list", 10, "tools", map[string]interface{}{"name": "tool"}, func(c *Client, s *Session) (int, error) {
		items, err := c.ListTools(context.Background(), s)
		return len(items), err
	}},
	{"resources/list", 11, "resources", map[string]interface{}{"uri": "file:///resource"}, func(c *Client, s *Session) (int, error) {
		items, err := c.ListResources(context.Background(), s)
		return len(items), err
	}},
	{"prompts/list", 12, "prompts", map[string]interface{}{"name": "prompt"}, func(c *Client, s *Session) (int, error) {
		items, err := c.ListPrompts(context.Background(), s)
		return len(items), err
	}},
}

func TestLegacyListIDsStayUniqueAcrossMethods(t *testing.T) {
	var ids []int
	calls := make(map[string]int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ids = append(ids, request.ID)
		calls[request.Method]++
		result := map[string]interface{}{}
		switch request.Method {
		case "tools/list":
			result["tools"] = []map[string]string{{"name": "tool"}}
		case "resources/list":
			result["resources"] = []map[string]string{{"uri": "file:///resource"}}
		case "prompts/list":
			result["prompts"] = []map[string]string{{"name": "prompt"}}
		default:
			t.Errorf("unexpected method %q", request.Method)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if calls[request.Method] == 1 {
			result["nextCursor"] = "next"
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0", "id": request.ID, "result": result,
		})
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	session := &Session{Endpoint: srv.URL}
	for _, tc := range listCases {
		count, err := tc.call(client, session)
		if err != nil || count != 2 {
			t.Fatalf("%s returned %d items, error %v", tc.method, count, err)
		}
	}
	if !slices.Equal(ids, []int{2, 3, 4, 5, 6, 7}) {
		t.Errorf("legacy request IDs = %v", ids)
	}
}

func TestListMethodsFollowEmptyCursor(t *testing.T) {
	for _, tc := range listCases {
		for _, modern := range []bool{false, true} {
			name := tc.method + "/legacy"
			if modern {
				name = tc.method + "/modern"
			}
			t.Run(name, func(t *testing.T) {
				calls := 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var req struct {
						Method string                 `json:"method"`
						ID     int                    `json:"id"`
						Params map[string]interface{} `json:"params"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Errorf("decode request: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if req.Method != tc.method {
						t.Errorf("method = %q, want %q", req.Method, tc.method)
					}
					cursor, present := req.Params["cursor"]
					if calls == 0 && present || calls == 1 && (!present || cursor != "") {
						t.Errorf("page %d cursor = %v, present = %t", calls+1, cursor, present)
					}
					wantID := tc.id
					if !modern {
						wantID = calls + 2
					}
					if req.ID != wantID {
						t.Errorf("page %d ID = %d, want %d", calls+1, req.ID, wantID)
					}
					calls++
					result := map[string]interface{}{tc.key: []interface{}{tc.item}}
					if modern {
						result["resultType"] = "complete"
					}
					if calls == 1 {
						result["nextCursor"] = ""
					} else {
						result["nextCursor"] = nil
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": req.ID, "result": result,
					})
				}))
				defer srv.Close()
				client, err := NewClient(srv.URL)
				if err != nil {
					t.Fatal(err)
				}
				count, err := tc.call(client, &Session{Endpoint: srv.URL, Modern: modern})
				if err != nil {
					t.Fatal(err)
				}
				if count != 2 || calls != 2 {
					t.Errorf("got %d items in %d calls, want 2 in 2", count, calls)
				}
			})
		}
	}
}

func TestListMethodsAcceptPageLimit(t *testing.T) {
	for _, tc := range listCases {
		t.Run(tc.method, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				result := map[string]interface{}{
					"resultType": "complete", tc.key: []interface{}{tc.item},
				}
				if calls < maxListPages {
					result["nextCursor"] = strconv.Itoa(calls)
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": tc.id, "result": result,
				})
			}))
			defer srv.Close()
			client, err := NewClient(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			count, err := tc.call(client, &Session{Endpoint: srv.URL, Modern: true})
			if err != nil || count != maxListPages || calls != maxListPages {
				t.Fatalf("got %d items in %d calls, error %v; want %d complete pages", count, calls, err, maxListPages)
			}
		})
	}
}

func TestListMethodsRejectIncompletePagination(t *testing.T) {
	for _, tc := range listCases {
		for _, mode := range []string{"limit", "repeated cursor", "RPC error", "missing items", "invalid cursor", "invalid entry"} {
			t.Run(tc.method+"/"+mode, func(t *testing.T) {
				calls := 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					result := map[string]interface{}{
						"resultType": "complete", tc.key: []interface{}{tc.item},
					}
					switch mode {
					case "limit":
						result["nextCursor"] = strconv.Itoa(calls)
					case "repeated cursor":
						result["nextCursor"] = ""
					case "RPC error":
						if calls == 1 {
							result["nextCursor"] = "next"
						} else {
							_ = json.NewEncoder(w).Encode(map[string]interface{}{
								"jsonrpc": "2.0", "id": tc.id,
								"error": map[string]interface{}{"code": -32602, "message": "Invalid cursor"},
							})
							return
						}
					case "missing items":
						delete(result, tc.key)
					case "invalid cursor":
						result["nextCursor"] = 42
					case "invalid entry":
						result[tc.key] = []interface{}{tc.item, "invalid"}
					}
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"jsonrpc": "2.0", "id": tc.id, "result": result,
					})
				}))
				defer srv.Close()
				client, err := NewClient(srv.URL)
				if err != nil {
					t.Fatal(err)
				}
				count, err := tc.call(client, &Session{Endpoint: srv.URL, Modern: true})
				if err == nil || count != 0 {
					t.Fatalf("got %d items, error %v; want an incomplete-inventory error", count, err)
				}
				if mode == "limit" && calls != maxListPages {
					t.Errorf("limit made %d calls, want %d", calls, maxListPages)
				}
				if mode == "repeated cursor" && calls != 2 {
					t.Errorf("repeated cursor made %d calls, want 2", calls)
				}
				if mode == "RPC error" && !strings.Contains(err.Error(), "Invalid cursor") {
					t.Errorf("RPC error lost its reason: %v", err)
				}
			})
		}
	}
}

func TestListMethodsRejectOversizedInventories(t *testing.T) {
	for _, tc := range listCases {
		t.Run(tc.method, func(t *testing.T) {
			items := make([]interface{}, maxListItems/2+1)
			for i := range items {
				items[i] = tc.item
			}
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				result := map[string]interface{}{"resultType": "complete", tc.key: items}
				if calls == 1 {
					result["nextCursor"] = "next"
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": tc.id,
					"result": result,
				})
			}))
			defer srv.Close()
			client, err := NewClient(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			count, err := tc.call(client, &Session{Endpoint: srv.URL, Modern: true})
			if err == nil || count != 0 || calls != 2 || !strings.Contains(err.Error(), "item limit") {
				t.Fatalf("got %d items in %d calls, error %v; want an incomplete inventory", count, calls, err)
			}
		})
	}
}

func TestListPagesBoundsCumulativeResponseBytes(t *testing.T) {
	page := func(cursor string) []byte {
		body, err := json.Marshal(map[string]interface{}{
			"jsonrpc": "2.0", "id": 10,
			"result": map[string]interface{}{
				"resultType": "complete", "tools": []interface{}{map[string]string{"name": "tool"}},
				"nextCursor": cursor,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	first, second := page("next"), page("")
	limit := len(first) + len(second) - 1
	calls, visited := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_, _ = w.Write(first)
		} else {
			_, _ = w.Write(second)
		}
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = client.listPagesBudget(t.Context(), &Session{Endpoint: srv.URL, Modern: true}, 10,
		"tools/list", "tools", limit, 10, func(items []interface{}) error {
			visited += len(items)
			return nil
		})
	if err == nil || !strings.Contains(err.Error(), "read limit") || calls != 2 || visited != 1 {
		t.Fatalf("got %d calls, %d visited items, error %v; want an incomplete second page", calls, visited, err)
	}
}
