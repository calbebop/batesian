# Protocol and advisory coverage

This page records what the live compatibility gates and endpoint rules actually
exercise. Last reviewed on 2026-12-20. A rule finding describes observed
behavior on the scanned surface; it does not establish that a particular
package or CVE is present.

## Protocol compatibility gates

| Protocol | Reference target | CI exercise | Limit |
|---|---|---|---|
| [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/) | Current [A2A Python SDK 1.x](https://github.com/a2aproject/a2a-python/releases) | Card discovery; JSON-RPC `SendMessage`/`GetTask`; HTTP+JSON `message:send`/`tasks/{id}`; confirmed `a2a-session-smuggle-001` on JSON-RPC | The SDK target is not a secured deployment. The rule check is on JSON-RPC only. |
| [A2A TCK 1.0.0.alpha3](https://github.com/a2aproject/a2a-tck/tree/5daf0144b4a4adbdefb62180739b13c5bd7d8196) | Pinned A2A Python SDK 1.4.1 fixture | Pinned Agent Card checks, HTTP+JSON `CORE-SEND-001`, and HTTP+JSON task lifecycle `CORE-GET-001` | This selected subset checks the fixture, not Batesian's security findings or full A2A conformance. JSON-RPC and the full task lifecycle remain outside the gate. |
| [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/) | Bundled mixed-binding tenant fixture | `a2a-multitenant-isolation-001` checks unscoped and matching scoped JSON-RPC and HTTP+JSON selections independently, including mixed cross-binding pairs, single scoped routes, and a card with all three standard bindings. | The fixture exercises the authorization oracle, not an official SDK deployment. Single scoped routes yield indicators without a reader own-route control; unmatched routes remain incomplete. |
| [A2A 1.0.1 versioning](https://a2a-protocol.org/v1.0.1/specification/#36-versioning) | Dual-version JSON-RPC tenant fixture | `a2a-multitenant-isolation-001` attributes a version-specific breach only when a card advertises v1.0 and v0.3 at the same unscoped URL, the owner reads the marked task on both versions, v1.0 denies the other principal, and v0.3 grants that principal while denying anonymous access. | This is a task authorization comparison, not a general protocol downgrade or client fallback check. |
| [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/) | Pinned [A2A Go SDK v2.9.0](https://github.com/a2aproject/a2a-go/releases/tag/v2.9.0) gRPC handler | `a2a-grpc-task-access-001` against protected, asymmetric, vulnerable, public, malformed, distinct tenant-route, mixed-route, single-route, and three-binding card controls in Go tests | Opt-in v1.0 `SendMessage`/`GetTask`, bounded `ListTasks`, and initial and marked later `SubscribeToTask` events when streaming is advertised. Single scoped routes support direct task reads only and yield indicators without a reader own-route control; unmatched routes remain incomplete. |
| [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/) | Pinned A2A Go SDK v2.9.0 gRPC handler | `a2a-grpc-push-config-001` against protected, vulnerable, public-task, unsupported, and scoped-route fixtures | Opt-in v1.0 create/get/list/delete of scanner-created callbacks, with owner readback and cleanup. Single scoped routes remain incomplete; callback delivery is not tested. |
| [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/) | Pinned A2A Go SDK v2.9.0 gRPC handler | `a2a-grpc-push-callback-auth-001` against correct, missing, and wrong webhook credentials, plus missing delivery controls | Opt-in v1.0 callback delivery on a disposable task. Requires a matching card route, local listener, confirmed config readback, and successful delivery control. External OOB collectors remain incomplete. |
| [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/) | Pinned A2A Go SDK v2.9.0 gRPC schema with protected and vulnerable fixtures | `a2a-grpc-extcard-auth-001` checks a complete authenticated `GetExtendedAgentCard` response before anonymous and fabricated-token reads on a matching advertised route | Requires an explicit gRPC target, bearer token, and `extendedAgentCard` capability. Unsupported operations and ambiguous responses remain inconclusive. |
| [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/) | Bundled vulnerable and bound push fixtures | JSON-RPC and HTTP+JSON subscription scope controls, including marked later events after an owner task update | These fixtures implement only the routes needed by the rule. |
| [A2A 0.3.0](https://a2a-protocol.org/v0.3.0/specification/) | Bundled JSON-RPC fixtures and Go test servers | Legacy method names, card shapes, and security rule controls in Go tests | There is no current official 0.3 SDK target in CI. |
| [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) | Current [MCP Python SDK 2.x](https://github.com/modelcontextprotocol/python-sdk/releases) | `server/discover`, initialization compatibility, session opening, and a clean two-principal cache-scope scan on PRs and weekly | The SDK server returns the same data to both test principals; the vulnerable cache-scope control is a Go fixture. |
| [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) | Current [MCP TypeScript server SDK 2.x](https://github.com/modelcontextprotocol/typescript-sdk/tree/main/packages/server) | `server/discover`, dual-era session opening, and a named tool call through Batesian's modern request headers on PRs and weekly | The fixture has no authentication or tenant policy; it checks protocol compatibility, not authorization findings. |
| [MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25) | Both dual-era SDK targets and bundled fixtures | Legacy `initialize` and session opening, plus rule controls | No official SDK in every supported language is exercised. |
| Go SDK [case-folding](https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-wvj2-96wp-fq3f) and [NUL-suffix](https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-q382-vc8q-7jhj) advisories | Pinned Go SDK v1.3.0, v1.4.0, and v1.4.1 Streamable HTTP handlers | `mcp-json-key-alias-001` reports the case-folded key on v1.3.0, the NUL-suffixed key on v1.4.0, and no finding on v1.4.1; no tools are invoked | This tests one legacy wire with JSON responses. It does not prove an intermediary policy bypass or cover every server deployment. |
| [MCP conformance v0.2.0](https://github.com/modelcontextprotocol/conformance/releases/tag/v0.2.0) | Current TypeScript SDK fixture | Pinned `tools-list` on 2026-07-28 and `server-initialize`/`tools-list` on 2025-11-25 | These scenarios validate the fixture's protocol shape. They do not measure Batesian's security rules or full server conformance. The modern stateless scenario requires diagnostic tools absent from this fixture. |

The 2024-11-05 HTTP+SSE transport is not covered. It uses a long-lived GET stream
and a separate POST endpoint rather than the Streamable HTTP request path used by
Batesian. See the [official Go SDK transport guide](https://go.sdk.modelcontextprotocol.io/protocol/).

The Python and TypeScript SDK dependencies intentionally float within a major
version. These gates catch changes in the current implementations; the fixtures
and Go tests pin expected protocol behavior when a dependency changes.

The [A2A TCK](https://github.com/a2aproject/a2a-tck) targets agent servers.
Its current main branch requires Python 3.15; the pinned alpha tag supports this
repository's Python 3.12 job. The pinned SDK fixture passes the selected card, send,
and get checks. The full TCK suite is not a CI gate: its JSON-RPC requests fail
against this SDK route, and some HTTP+JSON content type and error expectations
differ from the current SDK responses. Broader conformance needs a dedicated
agent fixture and a stable TCK release.

## A2A gRPC assessment

[A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/#grpc-protocol-binding)
defines gRPC using protobuf over HTTP/2. The
[official TCK](https://github.com/a2aproject/a2a-tck#transports) tests gRPC,
JSON-RPC, and HTTP+JSON conformance. Batesian's opt-in gRPC rules check both
directions of a v1.0 `SendMessage`/`GetTask` authorization boundary with the
official Go SDK handler as its compatibility fixture. The configured endpoint
must match a card-advertised address, and plaintext is limited to loopback.
The rule uses per-call deadlines, bounded list pages and responses, and samples
the first event of an advertised task subscription and a marked later event
after a confirmed owner update when the initial cross-principal event is unmarked.

The separate push-config rule checks get, list, create, and delete against a
disposable owner task after private-task controls. It checks each principal
direction and attempts to remove scanner-created callbacks. The finding is an
indicator unless an exact expected-denial policy applies. Callback delivery,
v0.3 gRPC, routes without a configured principal mapping, and path-based gRPC
proxies remain untested.
The TCK validates protocol behavior but does not establish a security finding.
A gRPC-only card must not make HTTP rules look clean when their bindings are
unavailable.

## Modern MCP state and cache checks

| Surface | Endpoint test | Current decision |
|---|---|---|
| [Public cache scope](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching) | Compare stable result content and metadata for two principals on `server/discover`, up to three comparable list pages, and up to five shared resources sampled across three list pages per principal. | `mcp-cache-scope-001` reports different principal results with positive public TTL or a cache-scope change across list pages as indicators. Later list pages require a common cursor; the rule does not test client cache behavior. |
| [MCP Skills](https://skills.extensions.modelcontextprotocol.io/specification/beta/skills) and [MCP Apps](https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx) | On the modern wire, compare `SKILL.md` and sampled supporting resources with their size and digest in refreshed Skills manifests; compare Apps tool UI references with resource reads. | `mcp-extension-consistency-001` requires stable repeated mismatches and reports capped or incomplete Skills walks as inconclusive. Skills is a beta extension, not core conformance. The rule does not load skills, execute tools, render Apps, or test host sandbox and approval behavior. |
| [MCP Events](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx) | Check advertised settings and bounded `events/list` descriptors. The header mismatch rule tests `Mcp-Name` on a nonexistent poll subject. With an operator-owned disposable event and trigger, `mcp-events-poll-scope-001` establishes two cursors before seeding an occurrence and compares exact private markers across principals. | The extension is beta. Listing checks do not validate entire JSON Schemas. The opt-in poll rule reports a matching cross-principal delivery as an indicator; empty or incomplete polls are inconclusive. Stream and webhook delivery are not tested. |
| [Subscriptions](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions) | With an operator-configured disposable resource and one update tool call, compare an explicit caller read denial against owner and caller update events. Also open an empty-filter stream as the owner. Require changed owner content, a matching subscribed update, and correlated subscription IDs. | `mcp-subscription-scope-001` reports cross-principal delivery or delivery to an empty-filter stream as separate indicators. It does not run without the configured trigger. Rejection, missing controls, and timeout remain inconclusive. |
| [Multi round-trip state](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr) | Compare a denied `resources/read` baseline with a retry using another principal's state, then verify content against an owner retry. | `mcp-mrtr-state-001` samples up to five resources across three list pages by default. An opt-in probe answers one approved elicitation form on an owner-only resource. It does not test arbitrary state tampering or expiry. A handoff is an indicator unless the operator declares an expected denial. |
| [Cross-client response isolation](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-jm63-cq47-j5jp) | Send concurrent resource reads from two isolated clients with colliding JSON-RPC IDs after stable and denied baseline controls. | `mcp-response-crossover-001` confirms only an observed cross-client response. It cannot identify an SDK version or rule out a timing-dependent race after bounded attempts. |

## MCP compatibility notes

The modern request builder mirrors `Mcp-Method` and named subjects into
`Mcp-Name`, including task IDs and named Events methods. Anonymous tool and
prompt list rules probe a modern server even when discovery omits the matching
capability. Tasks and
annotated-header probes follow up to ten `tools/list` pages and mark broken
pagination not tested.

OAuth authorization-server metadata is accepted only when its `issuer` matches
the issuer used for the well-known URL. Without protected-resource metadata,
same-origin discovery requires a verified 2025-03-26 MCP OAuth gate or an
explicit legacy opt-in; a colocated OAuth service alone is insufficient.
Protected-resource issuer URLs require HTTPS except on loopback, and cannot
contain a query or fragment. DCR rules probe up to three distinct advertised
issuers independently, report per-issuer outcomes, and retain findings when
another issuer cannot be tested.

The DCR redirect probe includes an S256 PKCE challenge but does not exchange
an authorization code. Legacy sessions
opened through shared wire discovery are closed with DELETE when the server
issues a session ID. The Origin and logging probes close issued legacy sessions;
session fixation keeps a confirmed session live for chained rules and closes it
when the scan ends. `probe` closes its authenticated and
anonymous legacy sessions, including after inventory errors. Servers may
decline cleanup with HTTP 405; stateless modern requests need no session cleanup.

Legacy `resources/read` may use `-32002` for a missing resource. The 2026-07-28
revision uses `-32602`. Some SDKs also use `-32001` for a missing session.
Batesian requires an explicit authorization message before treating either code
as a denial.

## MCP stdio assessment

Batesian accepts HTTP targets; its MCP client sends HTTP requests. [Stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)
instead launches a local server process and exchanges JSON-RPC over its standard
input and output. MCP's HTTP authorization framework does not apply to stdio;
local credentials normally come from the process environment. HTTP header,
Origin, OAuth discovery, and HTTP session rules would not apply directly;
tool and resource checks would need a transport adapter. A process is also
not a task or conversation identity under the
[2026-07-28 protocol](https://modelcontextprotocol.io/specification/2026-07-28/basic).

If added, stdio should be an explicit local-process mode with an executable,
argument array, working directory, and controlled environment. It must not
invoke a shell implicitly or inherit credentials silently. Bound startup,
responses, and output; keep stderr separate from protocol messages. On timeout,
cancel in-flight requests, close stdin, then terminate the process tree if it
does not exit. Cross-principal checks need
operator-defined identities and a shared backing store, otherwise they remain
not applicable. Report HTTP-only rules as not applicable rather than clean.

Keep this separate from the HTTP scan path until fixtures cover modern
`server/discover` and legacy `initialize` over stdio, process cleanup is tested
on Windows and Linux, and each rule has a stdio applicability decision. The
[MCP roadmap](https://blog.modelcontextprotocol.io/posts/mcp-roadmap/)
also proposes HTTP-native messaging over stdio, which may change the transport
implementation choice.

## Advisory-to-rule matrix

The tables separate an **endpoint behavior** that a bounded scan may see
from a **component or deployment condition** that needs package inventory,
client instrumentation, or host metrics. An existing rule may test a related
failure mode without establishing the cited advisory.

The version rule does not infer [mcp-remote](https://github.com/advisories/GHSA-6xpm-ggf7-wc3p)
client exposure or [Inspector](https://github.com/advisories/GHSA-7f8r-222p-6f5g)
and [MCPJam](https://github.com/advisories/GHSA-232v-j27c-5pp6) control-plane
versions from an MCP server handshake. Older Git releases and
[mcp-atlassian](https://github.com/sooperset/mcp-atlassian/blob/main/src/mcp_atlassian/servers/main.py)
also lack a reliable handshake-to-package version mapping. Verify those
components through package inventory and their relevant control interfaces.

### A2A Java SDK

This matrix includes Java SDK advisories published through 2026-12-18. Its
package version and authorization wiring are not exposed reliably by an Agent
Card, so Batesian does not identify an affected Java release from endpoint
behavior alone.

| Advisory | Endpoint visibility | Batesian coverage | Remaining verification |
|---|---|---|---|
| [Fail-open task authorization, GHSA-qw47-mcm5-934w](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-qw47-mcm5-934w) | Another caller may read a task, but an endpoint scan cannot establish the SDK version, handler wiring, or intended sharing policy. | `a2a-multitenant-isolation-001` requires a private-task control. `a2a-task-idor-001` requires anonymous creation to be denied. Both stay silent on a fully open server. `a2a-card-security-unenforced-001` requires a card that promises authentication. The opt-in `a2a-grpc-task-access-001` checks gRPC task reads, bounded lists, and initial subscriptions. None identifies this advisory. | Check the installed `server-common` version and `TaskAuthorizationProvider` wiring. Upgrade releases through 1.2.0.Final to 1.3.0.Final or later, and verify that production has an ownership policy rather than `a2a.authorization.required=false`. |
| [Push callback SSRF, GHSA-q78c-5jjq-57g8](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-q78c-5jjq-57g8) | A controlled callback can show delivery to the scanner's private listener. It cannot prove access to other internal addresses or redirect and DNS-rebinding bypasses. | `a2a-push-ssrf-001` reports observed private callback delivery as an indicator, not a confirmed exploit or SDK fingerprint. No callback is inconclusive when the listener is unreachable or the task finishes before delivery. | Check the installed `server-common` version, upgrade releases through 1.2.0.Final to 1.3.0.Final or later, and verify push destination and egress policy for resolved addresses and redirects. |
| [Client API-key redirect leak, GHSA-9rhm-2h4x-jwmx](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-9rhm-2h4x-jwmx) | A server can advertise a custom credential header and redirect, but the credential leak occurs in a Java client following that redirect. | No client-side test. Agent Card inspection does not establish how a client handles credentials. | Check the Java client version and redirect handling; releases through 1.2.0.Final are affected and 1.3.0.Final is patched. Use synthetic credentials in an isolated client test. |
| [REST push credentials in logs, GHSA-x32g-jvvm-4725](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-x32g-jvvm-4725) | A malformed push-config request may return an error, but the alleged exposure is in server logs, not the response. | No log-side test. Batesian does not submit credentials to provoke a logging failure. | Check the installed `transport-rest` version and log handling; releases through 1.2.0.Final are affected and 1.3.0.Final is patched. Verify with synthetic values and authorized log access. |
| [Android POST redirect leak, GHSA-4fpj-g9jf-9rgg](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-4fpj-g9jf-9rgg) | The leak occurs when the Android client follows a cross-authority redirect while sending a custom auth header. | No Android client-side test. | Check `http-client-android` independently: 1.3.0.Final and 1.3.1.Final are affected, and 1.3.2.Final is patched. Test redirects with synthetic credentials if needed. |
| [JDK GET/DELETE redirect leak, GHSA-f72f-v52v-99g2](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-f72f-v52v-99g2) | A redirect-capable injected JDK client may forward custom API-key headers to another authority. The leak occurs in the client. | No client-side redirect test. | Upgrade the JDK HTTP client to 1.5.0.Final or later; review injected redirect policies. |
| [Vert.x POST redirect leak, GHSA-w377-w7c6-c8hr](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-w377-w7c6-c8hr) | With redirect following enabled, the Vert.x client may forward authorization headers across authorities. | No client-side redirect test. | Upgrade the Vert.x HTTP client to 1.5.0.Final or later; keep cross-authority redirects disabled on older releases. |
| [v0.3 internal error disclosure, GHSA-3g5f-p97g-v55r](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-3g5f-p97g-v55r) | An unexpected compat-0.3 server exception may expose its message. No general remote trigger is established. | No safe, reliable fault-injection oracle. An ordinary error response does not identify this advisory. | Upgrade deployed compat-0.3 server modules to 1.5.1.Final or later; inspect error handling with controlled backend faults. |
| [Vert.x large-event stall, GHSA-hq8h-j5p7-hh96](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-hq8h-j5p7-hh96) | A large SSE event can stall an affected Vert.x client, not the scanned server. | No client-side stream test. | Upgrade `http-client-vertx` to 1.5.1.Final or later. |
| [v0.3 client class initialization, GHSA-p5mj-xmjm-8c2v](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-p5mj-xmjm-8c2v) | A malicious v0.3 JSON-RPC error can name a class for initialization in the Java client. | No client-side deserialization test. | Upgrade compat-0.3 client modules to 1.5.1.Final or later; avoid untrusted v0.3 peers on older releases. |
| [Cross-agent credential collision, GHSA-5v7g-8v7c-2wg5](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-5v7g-8v7c-2wg5) | A malicious Agent Card can reuse another agent's security-scheme name, but the credential leak depends on a Java client's shared credential store. | No client-side credential test. Card inspection cannot establish store scoping. | Upgrade the Java client to 1.6.0.Final or later and bind stored credentials to the intended agent or origin. |
| [Push SSRF via IPv6 encodings, GHSA-5vjf-r8q3-54vq](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-5vjf-r8q3-54vq) | A push URL may encode a blocked IPv4 address in IPv6. A remote callback alone does not prove access to a protected destination. | `a2a-push-ssrf-001` observes controlled callback delivery, not this address-classification bypass. | Upgrade `server-common` to 1.6.0.Final or later and restrict push egress. |
| [Push SSRF via 0.0.0.0/8, GHSA-c5mq-mqph-h2fp](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-c5mq-mqph-h2fp) | A push URL using a 0.0.0.0/8 address may reach a local service under certain network and scheme settings. | No probe targets private host addresses; the controlled callback rule does not establish this path. | Upgrade `server-common` to 1.6.0.Final or later and restrict push egress. |

The [ListTasks enforcement follow-up](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-6697-wp3p-5xgv)
is a defense-in-depth finding, not a demonstrated bypass under shipped defaults;
the advisory lists 1.5.1.Final as patched. The
[privileged workflow advisory](https://github.com/a2aproject/a2a-java/security/advisories/GHSA-5x2c-hmxq-xghm)
concerns that repository's CI credentials, not an A2A endpoint. Neither has a
sound remote scan oracle.

### MCP SDKs and reference servers

| Advisory | Observable from an MCP endpoint? | Batesian coverage | Remaining verification |
|---|---|---|---|
| [Python SDK session retention, GHSA-84m7-p3x7-pcfv](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-84m7-p3x7-pcfv) | Session creation is observable; unbounded retention and memory growth are not established by a short scan. | None specific. | Check installed SDK version, stateful mode, session limits, and process memory over time. |
| [Python SDK session principal mismatch, GHSA-jpw9-pfvf-9f58](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-jpw9-pfvf-9f58) | A second authenticated principal may be able to use the first principal's stateful HTTP session. | Opt-in `mcp-session-principal-001` checks this boundary on Streamable HTTP with two working bearer tokens and an operator-declared denial. It does not identify the SDK; `mcp-session-as-credential-001` checks missing credentials instead. | Check the installed SDK version and token-verifier subject mapping. Python SDK 1.27.2 fixes the built-in transport; custom authentication backends need an equivalent binding. HTTP+SSE is outside this rule. |
| [Python SDK experimental tasks, GHSA-hvrp-rf83-w775](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-hvrp-rf83-w775) | A second session may list or read a task created by the first. | `mcp-task-idor-001` checks cross-credential task reads with an approved tool, but does not test anonymous same-principal session isolation or identify this SDK issue. | Check whether `server.experimental.enable_tasks()` is enabled and the installed SDK version. Upgrade to 1.27.2 or later, or disable the experimental handlers. |
| [TypeScript SDK response crossover, GHSA-jm63-cq47-j5jp](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-jm63-cq47-j5jp) and [GHSA-345p-7cg4-v4c7](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-345p-7cg4-v4c7) | Potentially, with two isolated clients using colliding JSON-RPC IDs. | `mcp-response-crossover-001` confirms an observed cross-client resource response with a denied baseline and stable controls. It does not identify the package, version, or instance reuse pattern. | Inspect transport/server instance lifetime and SDK version; absence of a finding does not rule out the race or server-initiated message leakage. |
| [TypeScript SDK bearer audience, GHSA-rvq5-wwqv-78pq](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-rvq5-wwqv-78pq) and [Python SDK bearer audience, GHSA-w4fh-qvv9-3v23](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-w4fh-qvv9-3v23) | Acceptance of a valid token issued for a different resource is observable with operator-provided credentials. | The opt-in `mcp-oauth-audience-002` check compares a working target JWT with a JWT for another resource at an anonymous-gated MCP method. Acceptance is an indicator, not an SDK fingerprint; rejection is inconclusive without independent token validation. | Check the installed SDK version and resource validation settings. TypeScript uses `expectedResource` or `AuthInfo.resource`; Python uses `validate_token_resource` and `AccessToken.resource`. Upgrading alone does not enable the checks. |
| [Go SDK case-folded keys, GHSA-wvj2-96wp-fq3f](https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-wvj2-96wp-fq3f) | A server may dispatch a request with `Method` rather than the exact JSON-RPC `method` key. | `mcp-json-key-alias-001` compares correlated read-only `tools/list` responses. Acceptance is an interpretation indicator, not an SDK version or gateway bypass finding. | Inspect the installed SDK version and any exact-key policy gateway. Go SDK v1.3.1 fixed this parser behavior. |
| [Go SDK NUL-suffixed keys, GHSA-q382-vc8q-7jhj](https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-q382-vc8q-7jhj) | A server may dispatch `tools/list` when the `method` key has a trailing NUL. | The same read-only rule checks this variant separately. It does not send duplicate keys or execute tools. | Inspect the installed SDK version and gateway policy. Go SDK v1.4.1 fixed this parser behavior. Denial-of-service and client-only impacts are outside this endpoint probe. |
| [TypeScript SDK experimental task store, GHSA-22jm-h49p-29qw](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-22jm-h49p-29qw) | Cross-session task access can be observed after a safe task is created, but session sharing alone is not a general authorization failure. | `mcp-task-idor-001` tests authorization contexts, not same-principal session ownership; `mcp-task-access-001` targets the newer extension. Neither identifies this SDK issue. | Check for the 1.x `taskStore` option, the installed version, and task-store isolation. |
| [TypeScript SDK cross-origin credential redirects, GHSA-6prh-2h8m-c8cw](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-6prh-2h8m-c8cw) | The vulnerable behavior occurs in an MCP client following a redirect. | No client-side test. | Check client SDK versions and redirect policy; rotate credentials if they may have reached an untrusted origin. |
| [TypeScript SDK OAuth issuer confusion, GHSA-6qxp-vccf-f47h](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-6qxp-vccf-f47h) | A server can advertise an authorization server, but credential release occurs in a client with stored credentials. | No client-side test. Server-side DCR and confused-deputy rules test different trust boundaries. | Check client SDK version, stored credential issuer binding, and `expectedIssuer` for bundled providers. |
| [TypeScript SDK unbounded HTTP bodies and batches, GHSA-f897-62hf-6gxq](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-f897-62hf-6gxq) | The affected limits can be measured only by sending potentially disruptive requests. | No routine load or denial-of-service probe. | Check installed server and adapter versions, body size limits, and batch limits at the SDK or proxy. |
| [TypeScript SDK input validation exhaustion, GHSA-46jr-4wx8-v453](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-46jr-4wx8-v453) | Triggering memory exhaustion is unsafe for a routine endpoint scan. | No routine load or denial-of-service probe. | Check installed version, `maxToolInputElements`, and request body limits. The patched option is off by default. |
| [server-everything environment disclosure, GHSA-mvf5-2qqv-rg3c](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-mvf5-2qqv-rg3c) | Open tool listing, authentication, and Origin responses are observable. Environment exfiltration requires invoking `get-env`. | `mcp-tools-unauth-001` and `mcp-dns-rebind-origin-001` may report contributing behavior; neither proves this advisory. | Verify package version, network binding, CORS, and whether `get-env` exposes secrets. Do not invoke it during a routine scan. |
| [server-everything NAT64 guard gap, GHSA-38j4-j742-j7r3](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-38j4-j742-j7r3) | A NAT64 translator must route the embedded private IPv4 address; the advisory establishes the guard gap by code inspection. | `mcp-vulnerable-version-001` flags matching `mcp-servers/everything` releases. It does not call `gzip-file-as-resource` or establish SSRF. | Verify the installed version and network path; upgrade to 2.3.1 or later. |
| [mcp-server-git repository confinement bypass, GHSA-w766-5x43-whvw](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-w766-5x43-whvw) | A prepared nested `.git` indirection could expose an outside repository, but creating it changes target state. | `mcp-vulnerable-version-001` flags self-reported `mcp-git` versions from 2026.10.10 through 2026.10.27. It does not invoke Git tools or verify `--repository` confinement. | Verify the installed `mcp-server-git` version and whether an attacker can place a nested `.git` file inside the allowed repository. |
| [mcp-server-git repository configuration command execution, GHSA-6hqx-gqrx-c5r2](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6hqx-gqrx-c5r2) | Invoking even read-only Git tools against an untrusted repository can execute configured commands. | `mcp-vulnerable-version-001` flags mapped self-reported releases below 2026.11.11. It does not invoke Git tools. | Verify the installed version and upgrade to 2026.11.11 or later. Treat repository configuration as untrusted until patched. |
| [mcp-server-git alternate-store confinement bypass, GHSA-q74p-4wrc-q7w6](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-q74p-4wrc-q7w6) | A crafted object store or linked worktree can bypass `--repository`; constructing one changes local state. | `mcp-vulnerable-version-001` flags mapped 2026.10.28 through 2026.11.10 releases. It does not test confinement. | Upgrade to 2026.11.11 or later. On Windows, review the advisory's remaining junction limitation before relying on `--repository`. |
| [mcp-server-git crafted index path, GHSA-r2q8-f657-4r56](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-r2q8-f657-4r56) | A crafted Git index can make read-only diff tools return files outside `--repository`. | `mcp-vulnerable-version-001` flags mapped self-reported releases below 2026.11.18. It does not invoke Git tools. | Verify the installed version and repository trust; upgrade to 2026.11.18 or later. |
| [mcp-server-git submodule config execution, GHSA-8wv7-r664-7594](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-8wv7-r664-7594) | Git diff, checkout, or add can run commands named by an untrusted submodule. | Version indicator only; Batesian does not invoke Git tools. | Verify the installed version and submodule trust; upgrade to 2026.11.18 or later. |
| [mcp-server-git automatic maintenance execution, GHSA-h2g3-rwxm-xfm3](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-h2g3-rwxm-xfm3) | A merge can run `gc.recentObjectsHook` from repository configuration. | Version indicator for mapped releases from 2026.11.4 through 2026.11.17; no merge probe. | Verify the installed version and repository trust; upgrade to 2026.11.18 or later. |
| [mcp-server-git promisor config execution, GHSA-87qg-cmw8-jc5m](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-87qg-cmw8-jc5m) | A lazy fetch during a read-only Git operation can run a program from repository configuration. | Version indicator only; no Git operation is invoked. | Verify the installed version and repository trust; upgrade to 2026.11.18 or later. |
| [mcp-server-git merge include execution, GHSA-9vjp-x34c-xg6v](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-9vjp-x34c-xg6v) | A merge can make a previously absent configuration include executable. The post-write repository check remained incomplete in 2026.11.18. | Version indicator distinguishes the original execution path below 2026.11.18 from the remaining post-write gap in 2026.11.18. No merge probe. | Verify the installed version and repository trust; upgrade to 2026.11.27 or later for both fixes. |
| [mcp-server-git empty driver execution, GHSA-pm7p-vphh-2cg7](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-pm7p-vphh-2cg7) | An empty driver name can escape the repository configuration hardening. | Version indicator only; no Git operation is invoked. | Verify the installed version and repository trust; upgrade to 2026.11.18 or later. |
| [mcp-server-git Git LFS command execution, GHSA-6663-fm5v-gqm5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5) | Git LFS can run programs named in an untrusted repository's configuration. | Version indicator for mapped releases below 2026.11.27; no Git operation. | Verify Git LFS availability and installed version; upgrade to 2026.11.27 or later. |
| [mcp-server-git configured root retargeting, GHSA-3whj-m8jj-x97q](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3whj-m8jj-x97q) | A root `.git` pointer can redirect `--repository` to another repository. | Version indicator only; no repository operation. | Verify installed version and root ownership; upgrade to 2026.11.27 or later. |
| [mcp-server-git remote credential disclosure, GHSA-wvv2-676g-r57j](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wvv2-676g-r57j) | A crafted remote name or URL can expose credentials supplied by host Git configuration. | Version indicator for mapped releases from 2026.11.4 through 2026.11.18; no credential test. | Verify installed version and host Git rewrites; upgrade to 2026.11.27 or later. |
| [mcp-server-git repository path environment disclosure, GHSA-f33v-89w7-f9vc](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f33v-89w7-f9vc) | GitPython expands environment variables in `repo_path` and may return the expanded value in an error. | Version indicator only; no environment variable probe. | Verify installed version; upgrade to 2026.11.27 or later. |
| [mcp-server-git alternates race, GHSA-5pwg-5xfw-x322](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-5pwg-5xfw-x322) | A concurrent actor can rewrite the alternates file after confinement validation. | Version indicator only; no race probe. | Verify installed version and local write access; upgrade to 2026.11.27 or later. |
| [mcp-server-git ignored file overwrite, GHSA-qf89-h82f-h5r5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-qf89-h82f-h5r5) | A divergent `git_merge` can replace an ignored local file. | Version indicator only; no merge probe. | Verify installed version; upgrade to 2026.11.27 or later. |
| [mcp-server-git ext remote credential disclosure, GHSA-3vc8-qc33-7g2j](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3vc8-qc33-7g2j) | `git_remote` can expose credentials embedded in an `ext::` remote command. | Version indicator for self-reported 2026.11.4 through releases before 2026.12.18; no remote contents are read. | Verify installed version and remote configuration; upgrade to 2026.12.18 or later. |
| [server-filesystem path mismatch, GHSA-7rgq-gccq-qphx](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-7rgq-gccq-qphx) | Yes, with a configured allowed directory and approved metadata tool. | `mcp-filesystem-suffix-001` compares missing-path and denied-path controls with trailing quote and space siblings. `mcp-vulnerable-version-001` flags affected self-reported 1.x versions; earlier builds report a static server version. Neither identifies the installed package independently. | Check the installed package version and ensure the suffixed siblings are nonexistent in a controlled deployment. |
| [server-filesystem symlink metadata disclosure, GHSA-hhwq-wxfx-cj7g](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hhwq-wxfx-cj7g) | Yes, with a disposable symlink and outside file of known size. | `mcp-filesystem-symlink-001` compares denied direct metadata controls with the link's directory listing. `mcp-vulnerable-version-001` separately flags affected self-reported 1.x versions. Neither identifies the installed package independently. | Verify the installed package version and run the opt-in probe with an unchanged fixture. |
| [server-filesystem case-variant symlink write, GHSA-4gxg-m5jx-9j57](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-4gxg-m5jx-9j57) | Exploitation requires a case-insensitive filesystem, a prepared symlink, and a write or create operation. | `mcp-vulnerable-version-001` flags self-reported 1.x and 2.0.0 versions. The read-only symlink metadata rule does not test this write escape. | Verify the installed package version, filesystem case behavior, and allowed-directory layout. Test writes only in an isolated disposable fixture. |
| [server-filesystem parent-directory race, GHSA-53mr-w429-c597](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-53mr-w429-c597) | Exploitation requires a competing local actor to replace a validated parent directory before a write. | `mcp-vulnerable-version-001` flags self-reported 1.x and 2.0.0 versions. A bounded remote scan cannot prove the race is reachable. | Verify the installed package version and local filesystem threat model. Do not run a race exploit in routine scans. |
| [server-filesystem read path race, GHSA-p9cv-8g75-4xcg](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-p9cv-8g75-4xcg) | A competing local actor can swap a validated parent for a symlink before `read_text_file` opens it. | `mcp-vulnerable-version-001` flags mapped self-reported 1.x and 2.0 through 2.2 releases. It does not race a local path. | Verify the installed package version and local write access; upgrade to 2.3.0 or later. |
| [server-filesystem move source race, GHSA-7m4x-rv66-mxhh](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-7m4x-rv66-mxhh) | A competing local actor can redirect the source of a same-device move after validation. | `mcp-vulnerable-version-001` flags mapped self-reported 1.x and 2.0 through 2.2 releases. It does not move files or race a local path. | Verify the installed package version and local write access; upgrade to 2.3.0 or later. |
| [server-filesystem directory listing race, GHSA-rq2p-q7c4-6g27](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-rq2p-q7c4-6g27) | A competing local actor can swap a validated directory before a listing reads it. Windows 2.4.0 retained a narrower gap. | `mcp-vulnerable-version-001` flags mapped 1.x through 2.3 releases and reports a conditional indicator for 2.4.0. It cannot identify the host OS or race a path. | Verify installed version, host OS, and local write access; use 2.4.1 or later on Windows. |
| [server-filesystem quadratic head and tail reads, GHSA-rppc-7pwm-qf4p](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-rppc-7pwm-qf4p) | `read_text_file` can consume disproportionate CPU on a long line. | Version indicator for mapped 1.x through 2.4 releases or explicitly reported date releases from 2025.7.29 through 2026.8.31. A static `0.2.0` server version yields an unmapped inventory lead. No large file is read. | Verify installed package version; install 2.5.0 or later explicitly if on a date-based release. |
| [server-memory temporary file permission race, GHSA-48j5-hj63-c82c](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-48j5-hj63-c82c) | On Linux, a local actor with access to the graph directory can race a temporary symlink before `chmod`. | `mcp-vulnerable-version-001` flags mapped self-reported `memory-server` releases below 2.2.2. It does not attempt a local race. | Verify installed version, host OS, and graph directory permissions; upgrade to 2.2.2 or later. |
| [mcp-server-fetch IDNA SSRF, GHSA-v38p-wf49-hx2j](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-v38p-wf49-hx2j) | A controlled outbound callback may prove a fetch. It cannot by itself prove access to a private address. | `mcp-vulnerable-version-001` flags affected self-reported `mcp-fetch` versions. It does not invoke the `fetch` tool or establish SSRF. | Verify the installed package version and DNS behavior in an isolated network. |
| [mcp-server-fetch robots redirect bypass, GHSA-3jqg-r5pp-rmp2](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3jqg-r5pp-rmp2) | A controlled same-origin redirect can test whether Fetch checks robots policy at the destination. | `mcp-vulnerable-version-001` flags affected self-reported `mcp-fetch` versions from 2026.10.10 onward. The opt-in `mcp-fetch-robots-redirect-001` compares direct denial with redirect content on an owned canary origin. It does not test cross-origin hops. | Verify the installed package version and redirect policy; upgrade affected deployments to 2026.10.24 or later. |
| [mcp-server-fetch NAT64 SSRF, GHSA-66qx-2266-pmj6](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-66qx-2266-pmj6) | Potentially, on a network with NAT64 egress. | `mcp-vulnerable-version-001` flags affected self-reported `mcp-fetch` versions. It does not test NAT64 routing or invoke the `fetch` tool. | Verify the installed package version and network behavior in an isolated deployment. |
| [mcp-server-fetch IPv6 site-local guard gap, GHSA-3rxj-6jhw-qfv7](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3rxj-6jhw-qfv7) | A deprecated site-local address passes the address classifier; default hosts usually have no route to it. | `mcp-vulnerable-version-001` flags mapped self-reported releases below 2026.11.11. It does not send a fetch to a private address. | Verify the installed version and egress policy; upgrade to 2026.11.11 or later. |
| [mcp-server-fetch robots path bypass, GHSA-f9hh-cmx9-2f23](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f9hh-cmx9-2f23) | A fetch server may compare an unnormalized path with `robots.txt` while the origin serves the normalized path. | `mcp-vulnerable-version-001` flags mapped self-reported releases below 2026.11.11. The opt-in `mcp-fetch-robots-001` uses an owned canary origin and an approved read-only tool to compare canonical denial with alternate-path content. | Verify the installed version and robots policy; upgrade to 2026.11.11 or later. |
| [mcp-server-fetch robots path variants, GHSA-g7v6-hfx3-8rv6](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-g7v6-hfx3-8rv6) | Backslash separators or semicolon path parameters can bypass robots policy on origins that interpret them. | Version indicator for mapped releases below 2026.11.27. The opt-in `mcp-fetch-robots-001` tests selected variants when the owned origin serves the exact marker through each spelling. | Verify installed version and origin path handling; upgrade to 2026.11.27 or later. |
| [Rust SDK OAuth resource metadata fetch, GHSA-c9xm-49cp-xcr9](https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-c9xm-49cp-xcr9) | The malicious metadata is served by the endpoint, but the vulnerable fetch occurs in a client. | No client-side test. `mcp-oauth-metadata-ssrf-001` probes a server's DCR handling, a different direction of trust. | Inspect the client SDK version or run a client-side test. |

`mcp-vulnerable-version-001` matches a closed set of self-reported component
names and versions documented in [the MCP rules](rules-mcp.md#mcp-vulnerable-version-001).
It covers recent filesystem, memory, Everything, and fetch server releases above when
those reference servers report their exact names and package versions. The git server reports
`mcp-git` with its package version from the 2026.10.10 release onward. It
cannot infer an installed SDK version from a generic server name. Every match
is an indicator, not exploit confirmation.

**Log-only evidence.** The current [MCP Python SDK logging guide](https://github.com/modelcontextprotocol/python-sdk/blob/main/docs/handlers/logging.md)
uses process logging on stderr; those records do not appear in an endpoint
response. Batesian cannot verify claims that depend on server audit logs or
long-term telemetry from HTTP alone. `mcp-log-optin-001` tests protocol log
notifications on the wire, not a server's log sink. The official
[A2A Python](https://github.com/a2aproject/a2a-python/security/advisories)
and [A2A JavaScript](https://github.com/a2aproject/a2a-js/security/advisories)
repositories listed no published advisories on 2026-12-19; their endpoint
misconfiguration checks remain in [the A2A rules](rules-a2a.md).
