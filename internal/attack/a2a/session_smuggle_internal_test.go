package a2a

import (
	"context"
	"errors"
	"testing"
)

func TestClassifyHistoryMarker(t *testing.T) {
	const marker = "probe-marker"
	message := func(role interface{}) map[string]interface{} {
		return map[string]interface{}{
			"role":      role,
			"messageId": marker,
			"parts":     []interface{}{map[string]string{"text": marker}},
		}
	}
	missingRole := map[string]interface{}{
		"parts": []interface{}{map[string]string{"text": marker}},
	}
	otherMessage := func(role interface{}) map[string]interface{} {
		msg := message(role)
		msg["messageId"] = "server-assigned"
		return msg
	}

	tests := []struct {
		name    string
		history []interface{}
		want    historyMarkerState
	}{
		{name: "absent", history: []interface{}{map[string]interface{}{
			"role": "user", "parts": []interface{}{map[string]string{"text": "other"}},
		}}, want: historyMarkerAbsent},
		{name: "numeric user", history: []interface{}{message(float64(1))}, want: historyMarkerUser},
		{name: "user", history: []interface{}{message("user")}, want: historyMarkerUser},
		{name: "symbolic user", history: []interface{}{message("ROLE_USER")}, want: historyMarkerUser},
		{name: "numeric agent", history: []interface{}{message(float64(2))}, want: historyMarkerAgent},
		{name: "agent", history: []interface{}{message("agent")}, want: historyMarkerAgent},
		{name: "symbolic agent", history: []interface{}{message("ROLE_AGENT")}, want: historyMarkerAgent},
		{name: "marker in message ID only", history: []interface{}{map[string]interface{}{
			"role": "agent", "messageId": marker, "parts": []interface{}{map[string]string{"text": "other"}},
		}}, want: historyMarkerAbsent},
		{name: "marker in metadata only", history: []interface{}{map[string]interface{}{
			"role": "agent", "metadata": map[string]string{"marker": marker},
			"parts": []interface{}{map[string]string{"text": "other"}},
		}}, want: historyMarkerAbsent},
		{name: "marker in part metadata only", history: []interface{}{map[string]interface{}{
			"role": "agent", "parts": []interface{}{map[string]interface{}{
				"metadata": map[string]string{"marker": marker}, "text": "other",
			}},
		}}, want: historyMarkerAbsent},
		{name: "malformed history item", history: []interface{}{marker}, want: historyMarkerUnknown},
		{name: "missing role", history: []interface{}{missingRole}, want: historyMarkerUnknown},
		{name: "unrecognized role", history: []interface{}{message("moderator")}, want: historyMarkerUnknown},
		{name: "user over unknown", history: []interface{}{message("moderator"), message("user")}, want: historyMarkerUser},
		{name: "agent over unknown", history: []interface{}{message("moderator"), message("agent")}, want: historyMarkerAgent},
		{name: "user over missing role", history: []interface{}{missingRole, message("user")}, want: historyMarkerUser},
		{name: "agent over missing role", history: []interface{}{missingRole, message("agent")}, want: historyMarkerAgent},
		{name: "user over non-object", history: []interface{}{marker, message("user")}, want: historyMarkerUser},
		{name: "agent over non-object", history: []interface{}{marker, message("agent")}, want: historyMarkerAgent},
		{name: "user quote of injected agent", history: []interface{}{message("agent"), otherMessage("user")}, want: historyMarkerAgent},
		{name: "same ID under both roles", history: []interface{}{message("agent"), message("user")}, want: historyMarkerUnknown},
		{name: "conflicting ID with unrelated user", history: []interface{}{message("agent"), message("user"), otherMessage("user")}, want: historyMarkerUnknown},
		{name: "server assigned user ID", history: []interface{}{otherMessage("user")}, want: historyMarkerUser},
		{name: "server assigned agent ID", history: []interface{}{otherMessage("agent")}, want: historyMarkerUnknown},
		{name: "server assigned IDs under both roles", history: []interface{}{otherMessage("user"), otherMessage("agent")}, want: historyMarkerUnknown},
		{name: "server assigned user over unknown", history: []interface{}{otherMessage("user"), message("moderator"), missingRole, marker}, want: historyMarkerUser},
		{name: "agent with quotes under both roles", history: []interface{}{message("agent"), otherMessage("user"), otherMessage("agent")}, want: historyMarkerAgent},
		{name: "user with quotes under both roles", history: []interface{}{message("user"), otherMessage("user"), otherMessage("agent")}, want: historyMarkerUser},
		{name: "agent echo after normalized user", history: []interface{}{message("user"), map[string]interface{}{
			"role": "agent", "messageId": "reply", "parts": []interface{}{map[string]string{"text": "You said: " + marker}},
		}}, want: historyMarkerUser},
		{name: "agent echo without client turn", history: []interface{}{map[string]interface{}{
			"role": "agent", "messageId": "reply", "parts": []interface{}{map[string]string{"text": marker}},
		}}, want: historyMarkerUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyHistoryMarker(tt.history, marker); got != tt.want {
				t.Fatalf("classifyHistoryMarker() = %d, want %d", got, tt.want)
			}
			if len(tt.history) > 1 {
				reversed := make([]interface{}, len(tt.history))
				for i, item := range tt.history {
					reversed[len(tt.history)-1-i] = item
				}
				if got := classifyHistoryMarker(reversed, marker); got != tt.want {
					t.Fatalf("classifyHistoryMarker() in reverse order = %d, want %d", got, tt.want)
				}
			}
		})
	}
}

func TestWaitForSessionHistoryStopsOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitForSessionHistory(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitForSessionHistory() error = %v, want context.Canceled", err)
	}
}
