package a2a_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/calbebop/batesian/internal/attack"
	attacka2a "github.com/calbebop/batesian/internal/attack/a2a"
	protocola2a "github.com/calbebop/batesian/internal/protocol/a2a"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type grpcExtCardFixture struct {
	a2apb.UnimplementedA2AServiceServer
	mode   string
	calls  atomic.Int32
	tenant string
	card   *a2apb.AgentCard
}

func (f *grpcExtCardFixture) GetExtendedAgentCard(ctx context.Context, req *a2apb.GetExtendedAgentCardRequest) (*a2apb.AgentCard, error) {
	f.calls.Add(1)
	if req.GetTenant() != f.tenant {
		return nil, status.Error(codes.InvalidArgument, "wrong tenant")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	if got := md.Get("a2a-version"); len(got) != 1 || got[0] != "1.0" {
		return nil, status.Error(codes.InvalidArgument, "wrong version")
	}
	auth := strings.Join(md.Get("authorization"), "")
	switch {
	case auth == "Bearer owner-token":
		if f.mode == "control-denied" {
			return nil, status.Error(codes.Unauthenticated, "denied")
		}
		if f.mode == "malformed-control" {
			return &a2apb.AgentCard{Name: "partial"}, nil
		}
		return f.card, nil
	case auth == "":
		if f.mode == "anonymous" || f.mode == "both" {
			return f.card, nil
		}
		if f.mode == "ambiguous-anonymous" {
			return nil, status.Error(codes.Unavailable, "unavailable")
		}
	case strings.HasPrefix(auth, "Bearer batesian-invalid-"):
		if f.mode == "invalid" || f.mode == "both" || f.mode == "ambiguous-anonymous" {
			return f.card, nil
		}
		if f.mode == "ambiguous-invalid" {
			return nil, status.Error(codes.Unimplemented, "unavailable")
		}
	default:
		return nil, status.Error(codes.InvalidArgument, "unexpected credential")
	}
	return nil, status.Error(codes.Unauthenticated, "denied")
}

func newGRPCExtCardFixture(t *testing.T, mode string, scoped bool) (string, string, *grpcExtCardFixture) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcURL := "grpc://" + listener.Addr().String()
	fixture := &grpcExtCardFixture{mode: mode, card: &a2apb.AgentCard{
		Name: "Extended Agent", Description: "private description", Version: "1.0.0",
		Capabilities:        &a2apb.AgentCapabilities{ExtendedAgentCard: proto.Bool(true)},
		SupportedInterfaces: []*a2apb.AgentInterface{{Url: grpcURL, ProtocolBinding: "GRPC", ProtocolVersion: "1.0"}},
		DefaultInputModes:   []string{"text/plain"}, DefaultOutputModes: []string{"text/plain"},
	}}
	if scoped {
		fixture.tenant = "tenant-a"
		fixture.card.SupportedInterfaces[0].Tenant = fixture.tenant
	}
	grpcServer := grpc.NewServer()
	a2apb.RegisterA2AServiceServer(grpcServer, fixture)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() { grpcServer.Stop(); _ = listener.Close() })
	cardServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/agent-card.json" {
			http.NotFound(w, r)
			return
		}
		address := grpcURL
		if mode == "card-mismatch" {
			address = "grpc://127.0.0.1:1"
		}
		iface := map[string]string{"url": address, "protocolBinding": "GRPC", "protocolVersion": "1.0"}
		if scoped {
			iface["tenant"] = fixture.tenant
		}
		interfaces := []any{iface}
		if mode == "mixed" {
			iface["tenant"] = "tenant-a"
			interfaces = append(interfaces, map[string]string{
				"url": address, "protocolBinding": "GRPC", "protocolVersion": "1.0",
			})
		}
		capability := mode != "no-capability"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"supportedInterfaces": interfaces,
			"capabilities":        map[string]bool{"extendedAgentCard": capability},
		})
	}))
	t.Cleanup(cardServer.Close)
	return cardServer.URL, grpcURL, fixture
}

func TestGRPCExtCardAuthentication(t *testing.T) {
	for _, tc := range []struct {
		mode, severity string
		incomplete     bool
		scoped         bool
		calls          int32
	}{
		{mode: "protected", calls: 3},
		{mode: "anonymous", severity: "high", calls: 3},
		{mode: "invalid", severity: "critical", calls: 3},
		{mode: "both", severity: "high", calls: 3},
		{mode: "ambiguous-anonymous", incomplete: true, calls: 3},
		{mode: "ambiguous-invalid", incomplete: true, calls: 3},
		{mode: "control-denied", incomplete: true, calls: 1},
		{mode: "malformed-control", incomplete: true, calls: 1},
		{mode: "card-mismatch", incomplete: true},
		{mode: "no-capability", incomplete: true},
		{mode: "mixed", calls: 3},
		{mode: "invalid", severity: "critical", scoped: true, calls: 3},
	} {
		name := tc.mode
		if tc.scoped {
			name += "-scoped"
		}
		t.Run(name, func(t *testing.T) {
			base, grpcURL, fixture := newGRPCExtCardFixture(t, tc.mode, tc.scoped)
			body, _ := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(fixture.card)
			if err := protocola2a.ValidateAgentCard(body); err != nil {
				t.Fatalf("fixture card invalid: %v: %s", err, body)
			}
			opts := attack.Options{A2AGRPCTarget: grpcURL, Token: "owner-token", TimeoutSeconds: 2}
			if tc.scoped {
				opts.Token = ""
				opts.Principals = []attack.Principal{{Name: "owner", Token: "owner-token", Tenant: fixture.tenant}}
			}
			if tc.mode == "mixed" {
				opts.Token = ""
				opts.Principals = []attack.Principal{{Name: "owner", Token: "owner-token", Tenant: "tenant-a"}}
			}
			rule := attack.RuleContext{ID: "a2a-grpc-extcard-auth-001", Name: "gRPC extended card", Remediation: "enforce auth"}
			findings, err := attacka2a.NewGRPCExtCardAuthExecutor(rule).Execute(t.Context(), base, opts)
			if (err != nil) != tc.incomplete || err != nil && !errors.Is(err, attack.ErrInconclusive) {
				t.Fatalf("error = %v, want inconclusive %v", err, tc.incomplete)
			}
			if fixture.calls.Load() != tc.calls {
				t.Fatalf("gRPC calls = %d, want %d", fixture.calls.Load(), tc.calls)
			}
			if tc.severity == "" {
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].Severity != tc.severity || findings[0].Confidence != attack.ConfirmedExploit {
				t.Fatalf("findings = %+v, want one %s confirmed finding", findings, tc.severity)
			}
			if strings.Contains(findings[0].Evidence, "owner-token") || strings.Contains(findings[0].Evidence, "private description") {
				t.Fatalf("finding leaked card content or token: %+v", findings[0])
			}
		})
	}
}

func TestGRPCExtCardRequiresMatchingTenant(t *testing.T) {
	base, grpcURL, fixture := newGRPCExtCardFixture(t, "protected", true)
	rule := attack.RuleContext{ID: "a2a-grpc-extcard-auth-001"}
	opts := attack.Options{A2AGRPCTarget: grpcURL, Principals: []attack.Principal{{Token: "owner-token", Tenant: "other"}}}
	findings, err := attacka2a.NewGRPCExtCardAuthExecutor(rule).Execute(t.Context(), base, opts)
	if len(findings) != 0 || !errors.Is(err, attack.ErrInconclusive) || fixture.calls.Load() != 0 {
		t.Fatalf("findings = %+v, error = %v, calls = %d", findings, err, fixture.calls.Load())
	}
}
