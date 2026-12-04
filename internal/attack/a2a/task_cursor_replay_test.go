package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/calbebop/batesian/internal/attack"
	a2aattack "github.com/calbebop/batesian/internal/attack/a2a"
)

type cursorFixture struct {
	replayLeak      bool
	noCursor        bool
	replayWrongID   bool
	replayNoMarker  bool
	readerReadOpen  bool
	anonReadOpen    bool
	incompleteOwner bool
	lateReplayDeny  bool
	replayDenied    bool
	privateCard     bool
	rest            bool
}

func cursorAgent(t *testing.T, cfg cursorFixture) *httptest.Server {
	t.Helper()
	type task struct{ id, owner, marker string }
	var tasks []task
	if cfg.lateReplayDeny {
		tasks = []task{{id: "seed-a", owner: "a", marker: "seed"}, {id: "seed-b", owner: "b", marker: "seed"}}
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			if cfg.privateCard && r.Header.Get("Authorization") == "" {
				w.WriteHeader(401)
				return
			}
			bindings := `{"url":"http://` + r.Host + `/rpc","protocolBinding":"JSONRPC","protocolVersion":"1.0"}`
			if cfg.rest {
				bindings = `{"url":"http://` + r.Host + `/api","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}`
			}
			_, _ = w.Write([]byte(`{"name":"Cursor Agent","description":"test","version":"1.0.0","protocolVersion":"1.0","capabilities":{},"skills":[],"supportedInterfaces":[` + bindings + `]}`))
			return
		}
		caller := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer tok-")
		if r.Header.Get("Authorization") == "" {
			caller = ""
		}
		var request map[string]json.RawMessage
		var requestID string
		method := ""
		params := map[string]json.RawMessage{}
		if !cfg.rest && r.URL.Path == "/rpc" {
			if json.NewDecoder(r.Body).Decode(&request) != nil {
				w.WriteHeader(400)
				return
			}
			_ = json.Unmarshal(request["id"], &requestID)
			_ = json.Unmarshal(request["method"], &method)
			_ = json.Unmarshal(request["params"], &params)
		} else if cfg.rest && strings.HasPrefix(r.URL.Path, "/api/") {
			switch {
			case r.URL.Path == "/api/message:send":
				method = "SendMessage"
				_ = json.NewDecoder(r.Body).Decode(&params)
			case r.URL.Path == "/api/tasks":
				method = "ListTasks"
			case strings.HasPrefix(r.URL.Path, "/api/tasks/"):
				method = "GetTask"
			}
		}
		respond := func(result interface{}) {
			if cfg.rest {
				_ = json.NewEncoder(w).Encode(result)
			} else {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": requestID, "result": result})
			}
		}
		taskBody := func(tk task, marker bool) map[string]interface{} {
			text := tk.marker
			if !marker {
				text = "redacted"
			}
			return map[string]interface{}{
				"id": tk.id, "status": map[string]interface{}{"state": "TASK_STATE_COMPLETED"},
				"history": []interface{}{map[string]interface{}{"parts": []interface{}{map[string]string{"text": text}}}},
			}
		}
		switch method {
		case "SendMessage":
			if caller == "" {
				w.WriteHeader(401)
				return
			}
			var message struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			}
			_ = json.Unmarshal(params["message"], &message)
			marker := ""
			if len(message.Parts) != 0 {
				marker = message.Parts[0].Text
			}
			tk := task{id: "private-" + caller + "-" + string(rune('0'+len(tasks))), owner: caller, marker: marker}
			tasks = append([]task{tk}, tasks...)
			respond(taskBody(tk, true))
		case "GetTask":
			id := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
			if !cfg.rest {
				_ = json.Unmarshal(params["id"], &id)
			}
			for _, tk := range tasks {
				if tk.id == id {
					allowed := caller == tk.owner || (caller != "" && cfg.readerReadOpen) ||
						(caller == "" && cfg.anonReadOpen)
					if !allowed {
						w.WriteHeader(403)
						return
					}
					respond(taskBody(tk, true))
					return
				}
			}
			if cfg.rest {
				w.WriteHeader(404)
			} else {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"jsonrpc": "2.0", "id": requestID,
					"error": map[string]interface{}{"code": -32001, "message": "task not found"},
				})
			}
		case "ListTasks":
			if caller == "" {
				w.WriteHeader(401)
				return
			}
			var token string
			if cfg.rest {
				token = r.URL.Query().Get("pageToken")
				if r.URL.Query().Get("pageSize") != "1" || r.URL.Query().Get("historyLength") != "10" || r.URL.Query().Get("includeArtifacts") != "true" {
					t.Errorf("REST filters changed: %s", r.URL.RawQuery)
				}
			} else {
				_ = json.Unmarshal(params["pageToken"], &token)
				var size, history int
				var artifacts bool
				_ = json.Unmarshal(params["pageSize"], &size)
				_ = json.Unmarshal(params["historyLength"], &history)
				_ = json.Unmarshal(params["includeArtifacts"], &artifacts)
				if size != 1 || history != 10 || !artifacts {
					t.Errorf("JSON-RPC filters changed: %s", string(request["params"]))
				}
			}
			if cfg.incompleteOwner && caller == "a" && token != "" {
				w.WriteHeader(500)
				return
			}
			if cfg.lateReplayDeny && ((caller == "b" && strings.HasPrefix(token, "cursor-a-2")) ||
				(caller == "a" && strings.HasPrefix(token, "cursor-b-2"))) {
				w.WriteHeader(403)
				return
			}
			if cfg.replayDenied && ((caller == "b" && strings.HasPrefix(token, "cursor-a-")) ||
				(caller == "a" && strings.HasPrefix(token, "cursor-b-"))) {
				w.WriteHeader(403)
				return
			}
			cursorOwner := caller
			if cfg.replayLeak && strings.HasPrefix(token, "cursor-a-") {
				cursorOwner = "a"
			} else if cfg.replayLeak && strings.HasPrefix(token, "cursor-b-") {
				cursorOwner = "b"
			}
			visible := make([]task, 0, len(tasks))
			for _, tk := range tasks {
				if tk.owner == cursorOwner {
					visible = append(visible, tk)
				}
			}
			index := 0
			if token != "" {
				if strings.HasPrefix(token, "cursor-a-") || strings.HasPrefix(token, "cursor-b-") {
					index = int(token[len(token)-1] - '0')
				}
			}
			out := []interface{}{}
			next := ""
			if index < len(visible) {
				tk := visible[index]
				if caller != tk.owner && cfg.replayWrongID {
					tk.id = "different-task"
				}
				out = append(out, taskBody(tk, caller == tk.owner || !cfg.replayNoMarker))
				if index+1 < len(visible) && !cfg.noCursor {
					next = "cursor-" + visible[0].owner + "-" + string(rune('0'+index+1))
				}
			}
			respond(map[string]interface{}{"tasks": out, "nextPageToken": next})
		default:
			w.WriteHeader(404)
		}
	}))
}

func runCursor(t *testing.T, cfg cursorFixture) ([]attack.Finding, error) {
	t.Helper()
	srv := cursorAgent(t, cfg)
	defer srv.Close()
	exec := a2aattack.NewTaskCursorReplayExecutor(attack.RuleContext{ID: "a2a-task-cursor-replay-001"})
	return exec.Execute(context.Background(), srv.URL, enumOpts())
}

func TestTaskCursorReplay(t *testing.T) {
	for name, cfg := range map[string]cursorFixture{
		"jsonrpc leak":        {replayLeak: true},
		"rest leak":           {replayLeak: true, rest: true},
		"private card":        {replayLeak: true, privateCard: true},
		"scoped":              {},
		"replay denied":       {replayDenied: true},
		"no cursor":           {replayLeak: true, noCursor: true},
		"wrong id":            {replayLeak: true, replayWrongID: true},
		"redacted":            {replayLeak: true, replayNoMarker: true},
		"reader read open":    {replayLeak: true, readerReadOpen: true},
		"anonymous read open": {replayLeak: true, anonReadOpen: true},
		"incomplete owner":    {replayLeak: true, incompleteOwner: true},
		"late replay denial":  {replayLeak: true, lateReplayDeny: true},
	} {
		t.Run(name, func(t *testing.T) {
			findings, err := runCursor(t, cfg)
			leak := name == "jsonrpc leak" || name == "rest leak" || name == "private card"
			if leak {
				if err != nil || len(findings) != 2 {
					t.Fatalf("expected both directions to report, got findings=%d err=%v", len(findings), err)
				}
				for _, f := range findings {
					if f.Confidence != attack.ConfirmedExploit || f.Severity != "high" ||
						strings.Contains(f.Evidence+f.Description, "private-a-") ||
						strings.Contains(f.Evidence+f.Description, "batesian cursor probe") ||
						strings.Contains(f.Evidence+f.Description, "cursor-a-") {
						t.Fatalf("invalid or sensitive finding: %+v", f)
					}
				}
				return
			}
			if len(findings) != 0 {
				t.Fatalf("unexpected findings: %+v", findings)
			}
			if name != "scoped" && name != "replay denied" && !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("expected inconclusive, got %v", err)
			}
		})
	}
}
