# Changelog

## v1.8.2

[Compare with v1.8.1](https://github.com/calbebop/batesian/compare/v1.8.1...v1.8.2).

The catalog has 63 rules, up from 48 in v1.8.1: 22 A2A and 41 MCP.

### New rules

- A2A: scoped gRPC task access, push configuration lifecycle access, and task subscription scope.
- MCP authorization and isolation: cross-principal cache scope, resource subscriptions, task access, session binding, request-state replay, and response crossover.
- MCP implementation boundaries: Skills and Apps extension consistency, Fetch robots path and redirect enforcement, filesystem path suffixes and symlink metadata, and JSON-RPC method key aliases.

### Coverage and findings

- A2A task, push, and subscription probes cover more advertised bindings and check cross-principal access in both directions. An explicit expected-denial policy can confirm access violations when ownership cannot be inferred from responses alone.
- MCP probes cover current Tasks and Events extensions, OAuth audience and metadata boundaries, session lifecycle, and reference-server advisories. Optional probes for filesystem, Fetch, and resource subscriptions require operator-supplied test inputs.
- Findings more consistently distinguish confirmed behavior from incomplete checks. Reports redact probe secrets, task content, handles, and sensitive URLs; SARIF fingerprints remain stable for repeated subjects.
- Scan budgets can limit total execution time while preserving partial coverage in results.

### Compatibility and release checks

- Protocol checks cover A2A JSON-RPC, HTTP+JSON, and gRPC bindings and MCP legacy and stateless transports, including current SDK and conformance fixtures.
- Release verification checks snapshot archives and SBOMs before tagging. CI also tests the pinned Cosign installer without signing or publishing.

## v1.8.1

The v1.8.0 tag produced a draft but was not published. v1.8.1 includes the full
v1.8 update and the corrected draft verification.
[Compare with v1.7.0](https://github.com/calbebop/batesian/compare/v1.7.0...v1.8.1).

The catalog has 48 rules, up from 39 in v1.7.0: 19 A2A and 29 MCP.

### New rules

- A2A push callback authentication: `a2a-push-callback-auth-001`.
- MCP authorization and exposure: `mcp-origin-prefix-bypass-001`, `mcp-scope-confusion-001`, `mcp-shadow-surface-001`, and `mcp-vulnerable-version-001`.
- MCP tools and tasks: `mcp-param-header-mismatch-001`, `mcp-task-id-entropy-001`, `mcp-tool-param-traversal-001`, and `mcp-tool-poisoning-001`.

### Protocol coverage

- MCP probes select the stateless 2026-07-28 wire when available, use negotiated versions on legacy requests, and reject incomplete or mismatched responses.
- A2A probes validate Agent Cards and cover v1.0 and v0.3 JSON-RPC and REST paths for task, push notification, and extended-card checks.

### Results and operation

- OAuth token acquisition sends the MCP target as a resource indicator. Shadow-surface and session-smuggling findings require stronger evidence before confirmation.
- GitHub release notes use this curated changelog section rather than a full commit dump.
- JSON reports now have a schema version and per-rule outcomes. SARIF includes coverage status, evidence, stable fingerprints, and finding-specific severity.
- Findings require observed evidence for confirmed confidence. Failed prerequisites, invalid responses, partial probes, and unobserved callbacks are reported as incomplete, not clean.
- CLI output redacts configured secrets and escapes terminal control characters. Configuration discovery can be disabled, and `init` will not overwrite an existing file.
- The release pipeline verifies archives, CycloneDX SBOMs, checksums, signatures, and provenance before publishing.

## v1.8.0 (unpublished)

The tag was created, but the draft did not pass release verification or publish.
Use v1.8.1.

## v1.7.0

Introduced MCP 2026-07-28 support, four rules, and scheduled validation against third-party implementations. See the [v1.7.0 release notes](https://github.com/calbebop/batesian/releases/tag/v1.7.0).
