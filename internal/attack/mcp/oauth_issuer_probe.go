package mcp

import (
	"context"
	"errors"
	"fmt"

	"github.com/calbebop/batesian/internal/attack"
)

type oauthIssuerProbe func(context.Context, attack.Vars, *attack.HTTPClient, map[string]string) ([]attack.Finding, error)

func runOAuthIssuerProbes(ctx context.Context, target string, opts attack.Options, probe oauthIssuerProbe, fields ...string) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	client := attack.NewHTTPClient(opts, vars)
	issuers, discoveryErr := discoverOAuthIssuerFields(ctx, client, vars.BaseURL, opts, fields...)
	if discoveryErr != nil {
		return nil, discoveryErr
	}
	if len(issuers) == 0 {
		return nil, oauthNotApplicable(ctx, client, vars.BaseURL)
	}

	var findings []attack.Finding
	var errs []error
	for _, issuer := range issuers {
		outcome := attack.BindingOutcome{Binding: "MCP OAuth issuer", Endpoint: issuer.issuer}
		if issuer.notAttempted {
			outcome.Status = attack.BindingNotAttempted
			outcome.Reason = issuer.reason
		} else if issuer.fields == nil {
			outcome.Status = attack.BindingInconclusive
			outcome.Reason = issuer.reason
		} else {
			issuerVars := attack.NewVars(target, opts.OOBListenerURL)
			unauthClient := attack.NewUnauthHTTPClient(opts, issuerVars)
			found, err := probe(ctx, issuerVars, unauthClient, issuer.fields)
			findings = append(findings, found...)
			if err != nil {
				outcome.Status = attack.BindingInconclusive
				outcome.Reason = err.Error()
			} else {
				outcome.Status = attack.BindingTested
			}
		}
		opts.BindingState.Record(outcome)
		if outcome.Status == attack.BindingInconclusive || outcome.Status == attack.BindingNotAttempted {
			errs = append(errs, fmt.Errorf("%w: OAuth issuer %s: %s", attack.ErrInconclusive, issuer.issuer, outcome.Reason))
		}
	}
	return findings, errors.Join(errs...)
}
