package a2a

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/calbebop/batesian/internal/attack"
	"github.com/calbebop/batesian/internal/endpoint"
	"github.com/calbebop/batesian/internal/httpx"
	protocola2a "github.com/calbebop/batesian/internal/protocol/a2a"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

type GRPCExtCardAuthExecutor struct{ rule attack.RuleContext }

func init() {
	attack.Register("a2a-grpc-extcard-auth", func(rc attack.RuleContext) attack.Executor {
		return &GRPCExtCardAuthExecutor{rule: rc}
	})
}

func NewGRPCExtCardAuthExecutor(rc attack.RuleContext) *GRPCExtCardAuthExecutor {
	return &GRPCExtCardAuthExecutor{rule: rc}
}

type grpcExtCardRead struct {
	usable, denied bool
}

func (e *GRPCExtCardAuthExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	if opts.A2AGRPCTarget == "" {
		return nil, fmt.Errorf("%w: configure a2a_grpc_target or --a2a-grpc-target", attack.ErrInconclusive)
	}
	grpcTarget, err := attack.ParseA2AGRPCTarget(opts.A2AGRPCTarget)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", attack.ErrInconclusive, err)
	}
	if opts.Proxy != "" {
		return nil, fmt.Errorf("%w: A2A gRPC does not support --proxy", attack.ErrInconclusive)
	}
	validToken, tenant := opts.Token, ""
	if len(opts.Principals) > 0 {
		validToken, tenant = opts.Principals[0].Token, opts.Principals[0].Tenant
	}
	if strings.TrimSpace(validToken) == "" {
		return nil, fmt.Errorf("%w: a valid bearer token is required for the authenticated extended-card control", attack.ErrInconclusive)
	}
	if _, err := grpcCallContext(ctx, map[string]string{"authorization": "Bearer " + validToken}); err != nil {
		return nil, fmt.Errorf("%w: invalid gRPC bearer metadata: %v", attack.ErrInconclusive, err)
	}
	vars := attack.NewVars(target, opts.OOBListenerURL)
	if opts.DryRun {
		if opts.Recorder != nil {
			opts.Recorder.RecordGRPC(opts.A2AGRPCTarget, "GetExtendedAgentCard")
			opts.Recorder.RecordGRPC(opts.A2AGRPCTarget, "GetExtendedAgentCard")
			opts.Recorder.RecordGRPC(opts.A2AGRPCTarget, "GetExtendedAgentCard")
		}
		_, _ = attack.NewHTTPClient(opts, vars).GET(ctx,
			endpoint.AppendPath(vars.BaseURL, cardPathPrimary), a2aVersionHeaders(nil, "1.0"))
		return nil, nil
	}
	cardOpts := opts
	cardOpts.Token = validToken
	card, ok := grpcDiscoveryCard(ctx, attack.NewHTTPClient(cardOpts, vars), vars.BaseURL, nil)
	if !ok || !card.Capabilities.ExtendedAgentCard {
		return nil, fmt.Errorf("%w: no public Agent Card advertises extended-card support", attack.ErrInconclusive)
	}
	matched, routeTenant := false, ""
	for _, iface := range card.SupportedInterfaces {
		if !strings.EqualFold(iface.ProtocolBinding, "GRPC") || iface.ProtocolVersion != "1.0" {
			continue
		}
		address, scheme := grpcCardAddress(iface.URL)
		if address != grpcTarget.Address || ((scheme == "https" || scheme == "grpcs") != grpcTarget.Secure) {
			continue
		}
		if iface.Tenant == nil {
			matched, routeTenant = true, ""
			break
		}
		if *iface.Tenant != "" && *iface.Tenant == tenant {
			matched, routeTenant = true, tenant
		}
	}
	if !matched {
		return nil, fmt.Errorf("%w: no advertised A2A v1.0 gRPC route matches the target and configured tenant", attack.ErrInconclusive)
	}
	if opts.TimeoutSeconds <= 0 {
		opts.TimeoutSeconds = 10
	}
	requestTimeout, err := httpx.TimeoutDuration(opts.TimeoutSeconds)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gRPC request timeout: %v", attack.ErrInconclusive, err)
	}
	conn, err := dialA2AGRPC(grpcTarget, opts.SkipTLS)
	if err != nil {
		return nil, fmt.Errorf("%w: could not initialize A2A gRPC client: %v", attack.ErrInconclusive, err)
	}
	defer conn.Close()
	client := a2apb.NewA2AServiceClient(conn)
	control := readGRPCExtCard(ctx, client, requestTimeout, routeTenant, validToken)
	if !control.usable {
		return nil, fmt.Errorf("%w: valid bearer token did not return a complete extended Agent Card", attack.ErrInconclusive)
	}
	anonymous := readGRPCExtCard(ctx, client, requestTimeout, routeTenant, "")
	invalid := readGRPCExtCard(ctx, client, requestTimeout, routeTenant, "batesian-invalid-"+vars.RandID)
	var finding *attack.Finding
	switch {
	case invalid.usable && anonymous.denied:
		f := e.finding(opts.A2AGRPCTarget, routeTenant, true)
		finding = &f
	case anonymous.usable:
		f := e.finding(opts.A2AGRPCTarget, routeTenant, false)
		finding = &f
	}
	var incomplete error
	if !anonymous.usable && !anonymous.denied || !invalid.usable && !invalid.denied {
		incomplete = fmt.Errorf("%w: anonymous or fabricated-token gRPC extended-card response was ambiguous", attack.ErrInconclusive)
	}
	if finding != nil {
		return []attack.Finding{*finding}, incomplete
	}
	if invalid.usable {
		return nil, errors.Join(incomplete, fmt.Errorf("%w: fabricated token returned a card without an anonymous denial control", attack.ErrInconclusive))
	}
	return nil, incomplete
}

func readGRPCExtCard(ctx context.Context, client a2apb.A2AServiceClient, timeout time.Duration, tenant, token string) grpcExtCardRead {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	headers := map[string]string{}
	if token != "" {
		headers["authorization"] = "Bearer " + token
	}
	callCtx, err := grpcCallContext(callCtx, headers)
	if err != nil {
		return grpcExtCardRead{}
	}
	card, err := client.GetExtendedAgentCard(callCtx, &a2apb.GetExtendedAgentCardRequest{Tenant: tenant})
	if err != nil {
		code := status.Code(err)
		return grpcExtCardRead{denied: code == codes.Unauthenticated || code == codes.PermissionDenied}
	}
	if card == nil {
		return grpcExtCardRead{}
	}
	body, err := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(card)
	return grpcExtCardRead{usable: err == nil && protocola2a.IsCompleteAgentCard(body)}
}

func (e *GRPCExtCardAuthExecutor) finding(target, tenant string, invalid bool) attack.Finding {
	severity, title, probe := "high", "A2A gRPC extended card accessible without authentication", "anonymous"
	if invalid {
		severity, title, probe = "critical", "A2A gRPC extended card returned to a fabricated token", "fabricated Bearer token"
	}
	return attack.Finding{
		RuleID: e.rule.ID, RuleName: e.rule.Name, Severity: severity, Confidence: attack.ConfirmedExploit,
		Title:       title,
		Description: "GetExtendedAgentCard returned a complete Agent Card over the advertised gRPC interface without valid authentication.",
		Evidence: fmt.Sprintf("target: %s\ntenant route: %q\nauthenticated control: complete card\n%s: complete card\ncard content and credentials omitted",
			target, tenant, probe),
		Remediation: e.rule.Remediation, TargetURL: target, FingerprintKey: "grpc:extcard:" + tenant,
	}
}

var _ attack.Executor = (*GRPCExtCardAuthExecutor)(nil)
