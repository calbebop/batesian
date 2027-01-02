package a2a

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/calbebop/batesian/internal/attack"
	"google.golang.org/grpc"
)

type pushCallbackConfigClient struct {
	a2apb.A2AServiceClient
	created, readback *a2apb.TaskPushNotificationConfig
	readErr           error
}

func (c *pushCallbackConfigClient) CreateTaskPushNotificationConfig(context.Context, *a2apb.TaskPushNotificationConfig, ...grpc.CallOption) (*a2apb.TaskPushNotificationConfig, error) {
	return c.created, nil
}

func (c *pushCallbackConfigClient) GetTaskPushNotificationConfig(context.Context, *a2apb.GetTaskPushNotificationConfigRequest, ...grpc.CallOption) (*a2apb.TaskPushNotificationConfig, error) {
	return c.readback, c.readErr
}

func TestGRPCPushCallbackConfigReadback(t *testing.T) {
	const taskID, configID = "private-task", "private-config"
	const callback, token, credential = "https://callback.example/private", "private-token", "private-credential"
	config := func() *a2apb.TaskPushNotificationConfig {
		return &a2apb.TaskPushNotificationConfig{TaskId: taskID, Id: configID, Url: callback}
	}
	for _, tc := range []struct {
		name         string
		change       func(*pushCallbackConfigClient)
		inconclusive bool
		readback     string
	}{
		{name: "no authentication", readback: "no authentication returned"},
		{name: "no scheme", readback: "returned", change: func(c *pushCallbackConfigClient) {
			c.readback.Authentication = &a2apb.AuthenticationInfo{Credentials: credential}
		}},
		{name: "different scheme", readback: "returned", change: func(c *pushCallbackConfigClient) {
			c.readback.Authentication = &a2apb.AuthenticationInfo{Scheme: "Other", Credentials: credential}
		}},
		{name: "create task mismatch", inconclusive: true, change: func(c *pushCallbackConfigClient) { c.created.TaskId = "other-task" }},
		{name: "create URL mismatch", inconclusive: true, change: func(c *pushCallbackConfigClient) { c.created.Url = "https://other.example/private" }},
		{name: "create missing ID", inconclusive: true, change: func(c *pushCallbackConfigClient) { c.created.Id = "" }},
		{name: "read task mismatch", inconclusive: true, change: func(c *pushCallbackConfigClient) { c.readback.TaskId = "other-task" }},
		{name: "read ID mismatch", inconclusive: true, change: func(c *pushCallbackConfigClient) { c.readback.Id = "other-config" }},
		{name: "read URL mismatch", inconclusive: true, change: func(c *pushCallbackConfigClient) { c.readback.Url = "https://other.example/private" }},
		{name: "missing read", inconclusive: true, change: func(c *pushCallbackConfigClient) { c.readback = nil }},
		{name: "failed read", inconclusive: true, change: func(c *pushCallbackConfigClient) {
			c.readErr = errors.New(taskID + callback + token + credential)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &pushCallbackConfigClient{created: config(), readback: config()}
			if tc.change != nil {
				tc.change(client)
			}
			id, readback, err := grpcPushCallbackConfig(t.Context(), client, time.Second, nil, "", taskID,
				configID, callback, token, &a2apb.AuthenticationInfo{Scheme: "Bearer", Credentials: credential},
				&attack.TargetState{}, "grpc.example:443")
			if errors.Is(err, attack.ErrInconclusive) != tc.inconclusive || (!tc.inconclusive && err != nil) {
				t.Fatalf("unexpected readback error: %v", err)
			}
			if !tc.inconclusive && (id != configID || readback != tc.readback) {
				t.Fatalf("unexpected config ID or readback status: %q", readback)
			}
			output := readback
			if err != nil {
				output += err.Error()
			}
			for _, private := range []string{taskID, configID, callback, token, credential, "other-task", "other-config", "https://other.example/private"} {
				if strings.Contains(output, private) {
					t.Fatal("private config data leaked into readback status or error")
				}
			}
		})
	}
}
