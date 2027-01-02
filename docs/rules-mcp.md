# MCP Attack Rules

Batesian ships **44 rules** targeting the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/).
Every rule is an active probe: it sends crafted protocol traffic and judges the
server's actual response. Rules are deliberately scoped to MCP-specific semantics
(OAuth 2.1 authorization, DCR, audience binding, discovery-chain metadata-fetch
SSRF, protocol-version negotiation, tools/prompts/resources access control,
session-id handling, modern Streamable HTTP header/body validation, SSE resumption,
credential leakage into responses) rather than generic web hygiene.

Each finding carries a **confidence**:

- **confirmed** - a tested security boundary failed (for example, a forged token
  was accepted against a rejecting control).
- **indicator** - access or another risk-relevant posture was observed, but the
  response alone does not establish a policy violation.

An exact `expected_denials` entry can confirm observed access when the operator
declares that operation forbidden. It does not promote errors or unverified
access.

Rules that test action acceptance judge it at the **protocol layer**: a probe
counts as accepted only on HTTP 200 carrying a JSON-RPC `result` envelope. A 200
with a JSON-RPC `error` is a rejection. The filesystem suffix rule instead
compares path error responses to test where lookup occurred.

## Protocol currency

The HTTP rules cover the **Streamable HTTP** handshake revisions (`2025-03-26`
through `2025-11-25`) and, where noted below, the stateless `2026-07-28` wire.
Handshake requests use `initialize`; modern requests carry protocol metadata on
each call. Batesian does not implement the `2024-11-05` HTTP+SSE transport, which
uses a separate event stream and message endpoint. Downgrade checks that send a
`2024-11-05` version over Streamable HTTP test negotiation, not an SSE-only server.

The **[`2026-07-28` revision](https://modelcontextprotocol.io/specification/2026-07-28/changelog)**
makes MCP stateless. It replaces the `initialize`/`notifications/initialized`
handshake with per-request `_meta` and removes protocol-level sessions, the
`Mcp-Session-Id` header, the HTTP GET stream, `Last-Event-ID` resumability, and
`logging/setLevel`. It also moves tasks into an extension. Individual rules
whose surface changed carry a **Currency** note below.

Some current SDKs can serve both eras on one endpoint, but deployments can also
be modern-only. Modern-capable scan rules discover each available wire
independently and test modern-only servers. Rules that depend on a legacy
handshake or session cannot exercise that wire and mark the check not tested,
rather than clean.

`@modelcontextprotocol/server-everything` has its own release cadence and now
ships in the [2.x reference-server releases](https://github.com/modelcontextprotocol/servers/releases).
Its package version is not evidence of which protocol wire a deployment serves;
probe the endpoint instead.

Era detection is checked on PRs and weekly against the official Python SDK
(`.github/workflows/mcp-era-watch.yml`, using
`testdata/mcp_modern_era_server.py`).

Rules check reachability and, where relevant, advertised capabilities before
judging a target. If a rule cannot exercise its required wire, it reports
**inconclusive or skipped**, not clean.

For legacy-only rules, a rejected `initialize` produces a skip reason that
distinguishes missing credentials from rejected ones. An endpoint without
`initialize` may still be a valid modern-only MCP server; modern-capable rules
probe it through `server/discover`. `Could not reach a testable endpoint` means
no usable wire was established.

## OAuth-gated rules

`mcp-oauth-dcr-001`, `mcp-oauth-audience-002`, `mcp-token-replay-001`,
`mcp-oauth-metadata-ssrf-001` and `mcp-confused-deputy-001` need an OAuth surface
to test: an authorization-server or protected-resource document, or a registration
endpoint. When none is advertised they report **clean**, because a server without
OAuth is not applicable rather than insecure.

That holds only when Batesian can establish the target is an MCP server. If no
OAuth surface is found, a fallback checks legacy `initialize` responses and
then identifies modern-only servers separately. A modern-only response on that
path is **not tested** by these checks, rather than clean or unreachable. If
neither wire can be recognized, the target is also not tested.

OAuth URLs advertised by the target are followed only on the target's exact origin.
For deployments with a separate authorization server, explicitly add that origin to
the authorized scan scope with `--oauth-origin https://login.example.com` or the
`oauth_origins` config field. Scheme, host, and effective port must match; redirects
remain disabled.

`mcp-oauth-resource-metadata-001` checks RFC 9728 discovery after a valid MCP
response and an anonymous Bearer challenge establish an OAuth gate. A custom
authentication challenge or a challenge without MCP proof is not judged.

Discovery follows a `WWW-Authenticate` metadata URL when advertised. Otherwise,
it checks path-specific protected-resource metadata before the root fallback,
then follows its advertised authorization server. An unapproved
authorization-server origin leaves those rules not tested, not clean.
Issuer URLs with a query or fragment, or non-loopback HTTP, are invalid.
When metadata lists multiple distinct authorization servers, the DCR probes
test up to three in advertised order. Each issuer gets a separate registration
and outcome. Invalid or unapproved issuers and issuers beyond the limit are
reported as incomplete; findings from tested issuers remain in the report.

Without protected-resource metadata, Batesian uses same-origin authorization-server
metadata only after verifying an authenticated MCP `2025-03-26` handshake and an
anonymous Bearer challenge. For an older deployment whose version cannot be read,
`--mcp-legacy-oauth-discovery` or `mcp_legacy_oauth_discovery: true` explicitly
allows the fallback. This may probe an unrelated OAuth service on the same host,
so select it only when that service belongs to the MCP target.

### Client registrations are cleaned up

Three of them register an OAuth client, because what DCR accepts cannot be tested
without asking it to accept something: `mcp-confused-deputy-001` registers one whose
`redirect_uri` points off-origin, `mcp-oauth-dcr-001` one requesting privileged
scopes, and `mcp-oauth-metadata-ssrf-001` one whose metadata URLs point at the scan's
OOB listener. The first two attempt to delete the client afterwards via RFC 7592
client management, authenticated with the `registration_access_token` the server
itself issued. The metadata probe also attempts deletion after a local OOB wait.
External-OOB mode leaves its client registered so delayed callbacks remain
observable; remove it after verification.

The registrations declare `application_type: web` for their HTTPS callback URIs.

Cleanup is best effort and never changes a verdict. A server that returns no
`registration_client_uri`, no `registration_access_token`, or refuses the delete keeps
the client, and the finding's evidence says so and names it: every client is prefixed
`batesian-`, so leftovers are findable. A `registration_client_uri` on a different
host is reported rather than followed, for the same reason the operator's token is
never sent off-host.

The local-OOB SSRF probe deletes only after its wait: the registration is the
payload, and removing it first could cancel the fetch being observed.

## Both protocol wires

When a server answers **both** the handshake-based revisions and `2026-07-28`,
the four unauthenticated-access rules are exercised on each
wire: `mcp-resources-unauth-001`, `mcp-tools-unauth-001`,
`mcp-prompt-unauth-001` and `mcp-completion-unauth-001`. The two wires need not
be gated alike: a server can enforce authorization on one and not the other.

Three of those four read the advertised capability per wire, so a surface the server
exposes on only one era is probed only there. If modern discovery denies anonymous
access, the tools and resources rules also try their read-only list methods directly;
only a correlated response with modern result fields establishes that wire. The tools
rule only lists tools; the prompt and completion rules also probe `prompts/get` and
`completion/complete`.
`mcp-resources-unauth-001` deliberately does not gate, on either wire. A non-empty
`resources/list` answered without a credential is direct evidence of the disclosure,
and what a server advertised is not evidence about what it serves, so gating would
drop the case of a wire listing resources it never declared.

`mcp-dns-rebind-origin-001` is exercised on each wire for the same reason, with the
request each one speaks. Origin validation is normally middleware, so a server can
serve the two wires through different handlers and fix only one.

Findings from the 2026-07-28 wire carry a `[MCP 2026-07-28 wire]` suffix and name
the wire in their evidence, so a surface exposed on both produces two
distinguishable results rather than what looks like a duplicate. A legacy-only
target reports exactly what it reported before, with no suffix.

A modern request carries no session: the protocol version and client capabilities
travel in `params._meta`, the version is mirrored into `MCP-Protocol-Version`,
and the method into `Mcp-Method`. For named tool, prompt, resource, task and
Events requests, the subject is mirrored into `Mcp-Name`. The HTTP
headers are required; missing or mismatched routing headers and missing
request metadata are distinct protocol errors.

`mcp-log-optin-001` runs on the 2026-07-28 wire **only**, because the requirement
it tests was introduced by that revision and has no equivalent on an earlier one.
Against a target serving no such wire it reports itself not applicable rather than
clean.

## Endpoint discovery

A target that names a path is probed there. For a bare origin, legacy handshake
discovery tries `/mcp`, `/`, `/api` and `/rpc` in order and stops at the first
MCP endpoint. Modern-capable rules also check those paths with `server/discover`
until they find a modern wire, since it may be mounted separately. The two
anonymous list rules can probe a path whose modern discovery denies access, but
only a modern-shaped list response establishes that wire. After endpoint detection,
an explicit path keeps modern discovery and this fallback on that path. If neither
wire is usable, the rule reports that it could not test.

| Rule ID | Attack | Severity | Confidence | CWE |
|---|---|:---:|:---:|---|
| `mcp-oauth-dcr-001` | [OAuth DCR Scope Escalation](#mcp-oauth-dcr-001) | High | indicator | CWE-284 |
| `mcp-oauth-audience-002` | [OAuth Audience Matching Bug Probes](#mcp-oauth-audience-002) | High | confirmed / indicator | CWE-863 |
| `mcp-oauth-resource-metadata-001` | [OAuth Protected Resource Metadata](#mcp-oauth-resource-metadata-001) | Medium | indicator | CWE-436 |
| `mcp-token-replay-001` | [OAuth Token Signature and Audience Validation Bypass](#mcp-token-replay-001) | High / Critical | confirmed | CWE-294 |
| `mcp-resources-unauth-001` | [Unauthenticated Resource Read](#mcp-resources-unauth-001) | Info / High | indicator | CWE-200 |
| `mcp-resource-cursor-replay-001` | [Resource Cursor Replay Across Principals](#mcp-resource-cursor-replay-001) | Medium | confirmed | CWE-200 |
| `mcp-prompt-unauth-001` | [Prompt Templates Without Authentication](#mcp-prompt-unauth-001) | Medium / Info | indicator / policy-confirmed | CWE-862 |
| `mcp-tools-unauth-001` | [Tools Listed Without Authentication](#mcp-tools-unauth-001) | Info | indicator | - |
| `mcp-completion-unauth-001` | [completion/complete Without Authentication](#mcp-completion-unauth-001) | Medium / Info | indicator / policy-confirmed | CWE-862 |
| `mcp-logging-unauth-001` | [logging/setLevel Without Authentication](#mcp-logging-unauth-001) | Medium | indicator | CWE-862 |
| `mcp-task-idor-001` | [Task Readable Across Authorization Contexts](#mcp-task-idor-001) | Critical / High | confirmed | CWE-639 / CWE-200 |
| `mcp-task-access-001` | [MCP Tasks Extension Cross-Principal Access](#mcp-task-access-001) | High | indicator / policy-confirmed | CWE-639 |
| `mcp-cache-scope-001` | [Public Cache Scope Across Principals](#mcp-cache-scope-001) | Medium | indicator | CWE-524 |
| `mcp-extension-consistency-001` | [Extension Consistency](#mcp-extension-consistency-001) | Medium / Low | indicator | - |
| `mcp-subscription-scope-001` | [Resource Subscription Scope](#mcp-subscription-scope-001) | Medium | indicator | CWE-863 |
| `mcp-events-poll-scope-001` | [Cross-Principal Event Poll](#mcp-events-poll-scope-001) | Medium | indicator | CWE-863 |
| `mcp-mrtr-state-001` | [Cross-Principal Request State Replay](#mcp-mrtr-state-001) | High | indicator / policy-confirmed | CWE-639 |
| `mcp-response-crossover-001` | [Cross-Client Response Crossover](#mcp-response-crossover-001) | High | confirmed | CWE-362 |
| `mcp-init-downgrade-001` | [Protocol Version Downgrade Auth Bypass](#mcp-init-downgrade-001) | Critical | confirmed | CWE-757 |
| `mcp-era-downgrade-001` | [Protocol Era Downgrade Auth Bypass](#mcp-era-downgrade-001) | Critical | confirmed | CWE-757 |
| `mcp-session-fixation-001` | [Session ID Fixation](#mcp-session-fixation-001) | High | confirmed | CWE-384 |
| `mcp-header-body-split-001` | [Modern Header/Body Mismatch](#mcp-header-body-split-001) | Medium | indicator | CWE-436 |
| `mcp-json-key-alias-001` | [JSON-RPC Method Key Alias](#mcp-json-key-alias-001) | Low | indicator | CWE-436 |
| `mcp-param-header-mismatch-001` | [Annotated Parameter Header/Body Mismatch](#mcp-param-header-mismatch-001) | Medium | indicator | CWE-436 |
| `mcp-sse-resume-replay-001` | [SSE Resumption Cross-Session Replay](#mcp-sse-resume-replay-001) | High / Medium | confirmed / indicator | CWE-488 |
| `mcp-oauth-metadata-ssrf-001` | [OAuth DCR Metadata Fetch](#mcp-oauth-metadata-ssrf-001) | Info / High | indicator / confirmed | CWE-918 |
| `mcp-secret-canary-001` | [Credential Canary Reflected in Responses](#mcp-secret-canary-001) | Medium | confirmed | CWE-522 |
| `mcp-confused-deputy-001` | [OAuth Confused Deputy via redirect_uri](#mcp-confused-deputy-001) | High / Medium | confirmed / indicator | CWE-441 |
| `mcp-dns-rebind-origin-001` | [Origin Validation / DNS Rebinding](#mcp-dns-rebind-origin-001) | High | confirmed | CWE-350 |
| `mcp-jsonrpc-batch-bypass-001` | [JSON-RPC Batch Authentication Bypass](#mcp-jsonrpc-batch-bypass-001) | High | confirmed | CWE-288 |
| `mcp-session-as-credential-001` | [Session ID Accepted as a Credential](#mcp-session-as-credential-001) | High | confirmed | CWE-287 / CWE-565 |
| `mcp-session-principal-001` | [Session Principal Binding](#mcp-session-principal-001) | High | policy-confirmed | CWE-639 |
| `mcp-log-optin-001` | [Log Notifications Without a Per-Request Opt-In](#mcp-log-optin-001) | Medium | confirmed | CWE-200 / CWE-532 |
| `mcp-tool-param-traversal-001` | [Tool Path Traversal](#mcp-tool-param-traversal-001) | High / Medium | confirmed / indicator | CWE-22 |
| `mcp-filesystem-suffix-001` | [Filesystem Trailing-Character Boundary](#mcp-filesystem-suffix-001) | Medium | indicator | CWE-436 |
| `mcp-filesystem-symlink-001` | [Filesystem Symlink Metadata Exposure](#mcp-filesystem-symlink-001) | Low | indicator | CWE-200 |
| `mcp-fetch-robots-001` | [Fetch Robots Path Canonicalization](#mcp-fetch-robots-001) | Low | indicator | CWE-41 |
| `mcp-fetch-robots-redirect-001` | [Fetch Robots Redirect Enforcement](#mcp-fetch-robots-redirect-001) | Low | indicator | CWE-693 |
| `mcp-scope-confusion-001` | [Tool Scope Confusion](#mcp-scope-confusion-001) | High / Medium | confirmed / indicator | CWE-285 |
| `mcp-shadow-surface-001` | [Shadow MCP Surface on an Adjacent Port](#mcp-shadow-surface-001) | High / Medium / Low | indicator | CWE-488 |
| `mcp-tool-poisoning-001` | [Tool Manifest Integrity (Poisoning)](#mcp-tool-poisoning-001) | Medium | indicator | CWE-74 |
| `mcp-vulnerable-version-001` | [Known-Vulnerable Component Identity](#mcp-vulnerable-version-001) | High | indicator | CWE-1104 |
| `mcp-origin-prefix-bypass-001` | [Origin Prefix-Match Bypass](#mcp-origin-prefix-bypass-001) | High | confirmed | CWE-346 |
| `mcp-task-id-entropy-001` | [MCP Tasks Extension Handle Entropy](#mcp-task-id-entropy-001) | High / Medium | indicator | CWE-330 |

---

## Rule Details

### mcp-oauth-resource-metadata-001

**OAuth Protected Resource Metadata** | Severity: Medium | CWE-436

On an OAuth-gated MCP endpoint, checks the same-origin URL advertised in the
Bearer challenge. If no URL is advertised, tries the path-specific RFC 9728
well-known URI and then the root fallback. The document must return HTTP 200
with a JSON object, bind `resource` exactly to the identifier used for discovery,
and list at least one valid `authorization_servers` issuer URL. A valid root document may
describe the origin while the MCP endpoint lives at `/mcp`. Missing or invalid
metadata produces an **indicator** finding; transient fetch errors, off-origin
challenge URLs, and unverified gates remain **not tested**. Metadata is fetched
without the scan token, and its contents are omitted from findings.

---

### mcp-oauth-dcr-001

**OAuth Dynamic Client Registration Scope Escalation** | Severity: High | CWE-284

Sends a single **unauthenticated** dynamic client registration (DCR) requesting
admin/write scopes, then inspects the *granted* scope set. Open/anonymous DCR is
permitted by RFC 7591 and supported by the MCP spec, so it is **not** flagged on
its own - and neither is redirect-URI shape (loopback redirects are endorsed by
RFC 8252). The rule fires an **indicator** finding only when the granted scopes
still contain a privileged token, compared per whitespace-delimited scope token
(RFC 6749 section 3.3), not by substring. This is registration-time evidence: the
scope policy is permissive, but whether a privileged token is actually issued
depends on the grant/consent step, so manual verification is recommended. A server
that rejects the registration or reduces the grant to read-only produces no finding.
Findings list only recognized privileged scopes; the raw registration response is
omitted.

---

### mcp-oauth-audience-002

**OAuth Audience Matching Bug Probes** | Severity: High | CWE-863

Tests whether the server's `aud` matching logic is robust to common
implementation bugs, once the expected audience is known (via `--audience-claim`
or RFC 9728 auto-discovery). Without one, the outcome depends on whether anything
answered: an MCP server that advertises no metadata has no audience to check
against, so that is a **clean** result, while a target where nothing answered the
handshake is reported as **not tested**.

Every probe is derived from that expected value, and RFC 7519 section 4.1.3
compares the `aud` claim exactly, so a `--audience-claim` that does not byte-match
what the server uses makes all derived probes plain mismatches: the server refuses
them whether or not its matching logic is sound. Before reporting clean on an
operator-supplied value, the rule therefore checks it against the audience the
server advertises and reports **not tested** when the two disagree. The reason
omits both audience values; rerun without `--audience-claim` to use the
advertised value.
A finding is never withheld for a disagreement. Hostname case is the likeliest way
to hit this, since DNS is case-insensitive and audience comparison is not.

It submits a **negative control** plus up to four trap probes as forged HS256 JWTs:

- `aud-control-unrelated` - isolates the audience logic from blanket signature
  failures.
- `aud-substring-trap` - catches `Contains` / `HasPrefix` / `HasSuffix` matchers.
- `aud-case-canonicalization-trap` - catches case-folding matchers when the
  audience contains ASCII letters.
- `aud-default-port-trap` - catches default-port canonicalization for HTTP(S)
  audiences without a nondefault port.
- `aud-array-canary-only` - catches validators that skip the array-shape branch.

Every probe rides an MCP `initialize` request, and plenty of servers leave
`initialize` ungated and authorize the calls that follow - a probe accepted
there was accepted by a method that never looked at it. When any probe is
accepted, an anonymous `initialize` control establishes where the gate sits: if
`initialize` itself refuses the anonymous caller, its verdicts stand; if it
answers anyone, every probe is re-judged at the server's first advertised
listing (`ping` when nothing is listable), confirmed to refuse an anonymous
caller, and the evidence names that method. A server that answers both
anonymously is reported **not tested** - the unauthenticated-access rules own
that surface.

**Honest scope.** Because the probes are forged self-signed HS256 tokens,
acceptance indicates a *compound* failure of signature validation **and** audience
matching. The negative control disambiguates: if the control is accepted, the
server accepts any forged token regardless of audience, so the result is reported
as **blanket forged-token acceptance** (point at `mcp-token-replay-001`) rather
than misattributed to a specific matching bug. A trap acceptance is a
**confirmed** isolated matching bug only when the control was rejected; an
unjudged control downgrades trap acceptances to an **indicator**. A 2xx body
without a complete, correlated MCP `initialize` result is never itself
acceptance. Catching a server that validates signatures correctly but still
mishandles `aud` requires the separate opt-in check below.

Finding evidence names the probe, gate, and HTTP status without copying the
forged JWT or server response.

**Valid cross-audience token (opt-in).** Supply a working target bearer token
with `--token` or `BATESIAN_TOKEN`, plus a distinct token issued by the same
issuer for another resource through a target-bound config file. Use an
environment reference so the second token is not stored in the file:

```yaml
target: https://mcp.example.com/mcp
audience_claim: https://mcp.example.com/mcp
mcp_cross_audience_token: "${OTHER_RESOURCE_TOKEN}"
rule_ids:
  - mcp-oauth-audience-002
```

The expected audience may instead come from RFC 9728 protected-resource
metadata. Both tokens must be signed, unexpired JWTs with the same `iss`; the
target token must include that audience and the other token must exclude it.
The probe first requires anonymous refusal and acceptance of the target token
at the same read-only MCP method, then submits the other token. It checks
legacy `initialize` or a gated listing and modern `server/discover` or a gated
listing. An accepted other token is a **high indicator**. Batesian does not
verify that token's signature or its validity at the issuing resource, so
confirm its provenance before assigning the result to a server or SDK. A
rejected other token is **not tested**, since a bad or revoked token would look
the same. Opaque tokens, missing controls, and conflicting advertised metadata
are also **not tested**. Findings omit token values. Only the audience rule
uses `mcp_cross_audience_token`; the value is never a general scan principal.

---

### mcp-token-replay-001

**OAuth Token Signature and Audience Validation Bypass** | Severity: High / Critical | CWE-294

Submits forged bearer tokens the server cannot have validated: two HS256 tokens
signed with a random key (one with no `aud`, one with a wrong `aud`) and one
unsigned (`alg: none`). A compliant OAuth 2.1 resource server verifies the token
signature and the `aud` claim (RFC 9068, RFC 8707) and rejects all three.
Acceptance requires a successful, correlated MCP `initialize` result, so a
200 carrying an `invalid_token` JSON-RPC error is correctly treated as a rejection.

Before a **confirmed** finding is reported, an anonymous `initialize` control
establishes where the server actually examines tokens: plenty of servers leave
`initialize` ungated and authorize the calls that follow, and an acceptance by a
method that never looked at the token says nothing about validation. If
`initialize` itself refuses the anonymous caller, acceptance there is the
finding. If it answers anyone, the probes are re-run against the server's first
advertised listing (`ping` when nothing is listable), confirmed to refuse an
anonymous caller; only acceptance at that method is a finding. A server that
answers both anonymously is reported **not tested** - the unauthenticated-access
rules own that surface. A confirmed finding therefore means a forged or unsigned
token was accepted on a surface that gates: signature validation is absent,
which also defeats audience binding and enables replay.

Findings record the probe and gated method without copying forged tokens or
server responses.

`mcp-oauth-audience-002` also supports the opt-in valid cross-audience token
check described above.

---

### mcp-resources-unauth-001

**Unauthenticated Resource Read** | Severity: Info / High | indicator | CWE-200

Sends `resources/list` and `resources/read` with no credentials. MCP permits
public resources, so a non-empty list or benign read is **informational**. A read
containing a potential credential pattern is a **high indicator**, not proof that
the credential is live. Patterns include AWS/OpenAI/GitHub keys, private keys,
JWTs, password assignments, bearer headers, and URI userinfo credentials. The
matched pattern is cited without copying resource content into the finding.

Up to five resources are read, stopping at the first one that matches, and the
finding reports its position in the list. Resource URIs and content are omitted.
The list is capped at 4 MiB and 512 entries across ten pages per wire. Observed
resources remain findings if the list is incomplete; the rule outcome is
inconclusive.
Reading only the first would leave the severity to the server's list order, so
a public README listed ahead of database credentials could hide a concerning
read. The evidence states how many resources were examined and listed, so a
bounded run is distinguishable from one that examined every resource.

---

### mcp-resource-cursor-replay-001

**Resource Cursor Replay Across Principals** | Severity: Medium | confirmed | CWE-200

On the `2026-07-28` wire, this rule walks `resources/list` for two configured
principals. It selects a resource on a later owner page that is absent from the
reader's complete listing. The owner must read it successfully, while the reader
and an anonymous caller must be denied direct reads. It repeats the owner's page
and then sends its cursor with the reader's credentials. A **confirmed** finding
requires the same resource metadata in the replay response. The rule checks
both directions, up to four pages and four candidates per direction.
List and direct-read responses are capped at 1 MiB per request.

Rejected cursors are clean for the tested candidate. An incomplete list, changed
metadata, oversized response, missing read controls, or a changed reader
baseline remains **not tested**. Resource URIs, metadata, cursor values, and
content stay out of findings.

---

### mcp-prompt-unauth-001

**Prompt Templates Without Authentication** | Severity: Medium / Info | indicator / policy-confirmed

Sends `prompts/list` and `prompts/get` without credentials. Prompt templates can
encode system-level instructions and internal context that were not intended to be
public. The prompts capability is read from the `initialize` or
`server/discover` result for the wire being tested, not from a substring match.
On the modern wire, the rule also tries `prompts/list` when the capability is
omitted, so a reachable but unadvertised list is not reported as clean.
The rule tries up to ten listed prompts, stopping at the first readable
template. A list-only observation is **info**; retrieving template content as
well is **medium**. Both are indicators until the intended access policy is
known. An exact `expected_denials` entry for `mcp.prompts.list` or
`mcp.prompts.get` can confirm the matching observation. A server that requires
auth, or does not implement `prompts/list`, produces no finding.
Pagination is capped at 4 MiB and 512 entries across ten pages per wire. A
malformed cursor, non-authorization JSON-RPC error or interrupted read leaves
the verdict incomplete; observed content access remains in the findings, but
prompt text and names are omitted.

---

### mcp-tools-unauth-001

**Tools Listed Without Authentication** | Severity: Info | indicator

The rule reports the count of tools returned by anonymous `tools/list` as
**informational**. Tool names and metadata are omitted from findings. Public
catalogs can be intentional. It never sends `tools/call`, so invocation
authorization remains untested. Normally the tools
capability is confirmed from `initialize` or `server/discover`; when anonymous
modern discovery is denied, a modern-shaped direct list response can establish
the wire instead. A modern server with no advertised tools is also checked by
`tools/list`; a missing method produces no finding. An unknown name is not
guaranteed harmless on a server under test. A protected list produces no finding.
The rule records a verdict for each discovered wire. Its paginated inventory is
capped at 4 MiB and 512 tools across ten pages per wire. If pagination or the
budget stops the list, observed tools remain a finding and that wire is
inconclusive.

---

### mcp-completion-unauth-001

**completion/complete Without Authentication** | Severity: Medium / Info | indicator / policy-confirmed

`completion/complete` returns autocompletion suggestions for prompt arguments and
resource-template URIs; servers that support it advertise the `completions`
capability, which is read from the `initialize` or `server/discover` result.
Sensitive suggestions should be access-controlled according to deployment policy.
An anonymous result envelope is an **info indicator**; a generic
non-authentication JSON-RPC error is also an indicator because validation
middleware may have produced it before method dispatch. Real suggestion values
for a discovered prompt or resource template produce a **medium indicator**.

Findings include the number of returned suggestions, not their values. Discovered
prompt names, argument names, and resource URI templates are also omitted.

An exact `expected_denials` entry for `mcp.completion.complete` can confirm a
result or value disclosure, but not an error response.
The rule falls back to a synthetic reference when discovery is unavailable.
Prompt and resource-template discovery is capped at 4 MiB and 512 entries
per list across ten pages.
Malformed entries, failed pages, repeated cursors, and the reference cap leave the
inventory incomplete; observed disclosures remain findings with that limitation
in evidence. If no probe establishes reachability, incomplete discovery is
reported as inconclusive rather than clean. The probe is read-only and sends an
empty prefix. A server that requires auth or does not advertise completions
produces no finding.

---

### mcp-logging-unauth-001

**logging/setLevel Without Authentication** | Severity: Medium | CWE-862

`logging/setLevel` sets the server's minimum log verbosity. The rule checks the
advertised `logging` capability, then sends an anonymous request with an invalid
level. A result envelope is a medium **indicator**: accepting a bogus level does
not prove that a valid level change works. A non-authentication JSON-RPC error
is also a medium **indicator** and may come from validation before dispatch.
An auth rejection or missing capability produces no finding.

**Currency.** `logging/setLevel` is normative in revisions 2024-11-05 through
2025-11-25. The **2026-07-28** revision **removes the method outright** (log
level is now set per-request via `io.modelcontextprotocol/logLevel` in `_meta`)
and deprecates the Logging feature as a whole. This rule therefore applies to
servers on the earlier revisions. Because it gates on the advertised `logging`
capability, a 2026-07-28 server is skipped rather than producing a false result.

---

### mcp-task-idor-001

**Task Readable Across Authorization Contexts** | Severity: Critical / High | CWE-639 / CWE-200

MCP 2025-11-25 added durable **tasks**: a task-augmented `tools/call` returns a
`taskId` immediately, and the caller later reads execution state with `tasks/get`
and the underlying tool output with `tasks/result`. The spec's Security
Considerations require that "receivers MUST reject `tasks/get`, `tasks/result`,
and `tasks/cancel` requests for tasks that do not belong to the same
authorization context as the requestor".

The rule needs **two distinct credentials**, because that requirement binds tasks
to an *authorization context* and crossing it needs two of them. Pass two
`--principal` flags (or a config with two principals); with fewer, or with two
principals presenting the same credential, it reports **not tested** rather than
clean. Two identities differing only by a gateway-resolved header are two
contexts, and those headers are sent. Session ids are **not** authorization
contexts, so the rule does not compare them: a server that binds tasks to the
credential but not additionally to the session is conformant, and requiring the
two session ids to differ also made the rule a silent no-op against every
stateless deployment, which mints none.

The rule creates a distinct task as each principal and checks access from the
other principal. A reused task ID leaves the second direction not tested. It
reports three failures, all **confirmed**:

- An accepted cross-context `tasks/get` discloses another context's task
  metadata: status, timing, and status messages (**high**).
- An accepted cross-context `tasks/result` discloses the **actual tool output**
  the task produced, not metadata (**critical**).
- An accepted cross-context `tasks/list` **enumerates** another context's tasks
  (**critical**). This is the strongest of the three because it needs no prior
  knowledge of a task id. It is gated on the `tasks.list` capability and is
  checked independently of the by-id failures: the spec requires anything
  gettable to also be listable, but not the converse, so a server can scope
  `tasks/get` and still leak the list. Batesian follows up to four list pages,
  capped at 4 MiB and 512 tasks per listing. An unfinished or capped walk
  reports not tested for unobserved tasks.

For by-ID findings, the owner must read the created task, the other principal
must receive a refusal for a never-issued ID, and `tasks/get` must return the
requested task ID with a valid status. A `tasks/result` finding also requires a
refused unknown-ID control, matching related-task metadata, and output matching
the owner's result. Unanswered controls leave those subchecks not tested;
`tasks/list` is assessed independently. Findings from one direction survive an
incomplete check in the other. Findings redact task IDs, status messages, and
tool output.

A finding requires an anonymous initialize or task creation refusal, or an
anonymous task read refusal after open creation. A server with no authentication is
suppressed here rather than mislabelled as broken object-level authorization. A
server that scopes tasks to their creating context answers the cross-context read
with `-32602` and produces no finding.

If `initialize` reports an unknown protocol revision without the core tasks
capability, the rule reports **not tested**. The revision alone cannot establish
whether that task surface is absent.

Every precondition reports **not tested** rather than clean when it produced no
verdict: a `tools/list` this principal cannot read, a task creation that was
refused or errored, an anonymous control that returned no answer, and a
cross-context read that never landed. Only a listing that was read and contained
no safely-annotated tool is a genuine not-applicable.

**Safety.** Creating a task invokes a real tool. Pass its exact name with
`--mcp-invoke-tool` (or `mcp_invoke_tools` in config) after reviewing it. The
rule also requires a task-capable tool with a consistent `readOnlyHint: true`,
but server-supplied annotations are not a safety guarantee. Missing approval
reports not tested; unannotated and non-read-only tools are never called.
Batesian checks up to ten `tools/list` pages for an approved task tool and
reports not tested if that page walk does not finish.
Because `tasks/result`
blocks until a task is terminal, the rule polls `tasks/get` within a bounded
budget and requests the result only once the task has finished.
It closes each stateful session with a bounded, best-effort DELETE, including
sessions whose initialization notification fails.

**Currency.** Tasks were introduced as experimental in 2025-11-25, and the
**2026-07-28** revision moved them out of the core protocol into the
`io.modelcontextprotocol/tasks` extension: the blocking `tasks/result` is
replaced by polling `tasks/get`, `tasks/update` is added, and **`tasks/list` is
removed**. This rule targets the 2025-11-25 core shape and gates on the core
`tasks` capability, so a 2026-07-28 server advertising the extension instead is
skipped rather than mis-tested. The modern extension is covered by
`mcp-task-access-001`.

---

### mcp-task-access-001

**MCP Tasks Extension Cross-Principal Access** | Severity: High | CWE-639

This rule probes the MCP 2026-07-28 `io.modelcontextprotocol/tasks` extension.
It requires two named principals with distinct credentials and an exact
`--mcp-invoke-tool` approval for a tool advertising `readOnlyHint: true`. The
rule tests each principal as task owner with at most two approved tool calls
per direction. It confirms the owner can read the task, then tries `tasks/get`
as the other principal after a nonexistent-ID control. A completed result can
be returned in `tasks/get`, so a valid task response counts as observed access.
Task IDs and result content stay out of the evidence.

When the owner's task is waiting on a form elicitation, the other principal
sends `tasks/update` with a `decline` response to one outstanding request. The
rule creates a separate task for `tasks/cancel` and sends cancellation as the
other principal only while the owner observes it active. Accepted update and
cancel acknowledgements show that the server accepted those requests; they do
not prove the task changed state or stopped.
The rule first checks that the same method rejects a nonexistent task; a
server that acknowledges any task ID yields no update or cancel finding.
The rule does not send form data, answer sampling requests, or cancel tasks it
did not create.

A finding from one direction remains available if the other direction is not
testable. The rule attempts to cancel its disposable tasks after each direction,
including when the scan is interrupted.

Cross-principal access is an **indicator** because a task ID can be an
intentional bearer capability. If the deployment should deny a specific
relationship, set `expected_denials` for `mcp.tasks.get`, `mcp.tasks.update`,
or `mcp.tasks.cancel` with the caller and owner principal names. Only a
matching observed access is promoted to **confirmed**. Absent task handles,
handles reused across owners, missing approval, malformed replies, and
unanswered subchecks remain **not tested**. `tasks/update` is skipped when no
safe form elicitation is pending.
The scan then reports that subcheck as not tested rather than clean.

---

### mcp-cache-scope-001

**Public Cache Scope Across Principals** | Severity: Medium | indicator | CWE-524

The 2026-07-28 caching model permits a result marked `cacheScope: public` to
be reused across authorization contexts. This rule compares `server/discover`
and advertised list methods under two configured, distinct principals. For
resources listed to both principals, it also walks up to three list pages per
principal and reads up to five shared URIs sampled across those pages.
It reads each result twice in A-B-A-B order. One medium indicator requires both
principals to return stable but different results, including result metadata,
each with a positive public TTL that overlaps the other principal's request.
Another reports a stable change in `cacheScope` between comparable pages of the
same list, which the specification prohibits. Evidence omits result content,
resource URIs, cursors, and credentials.

The rule does not simulate a client cache or prove that a shared cache served
the wrong result. It compares up to three list pages when both principals
receive the same cursor; different cursors cannot be compared as the same
cache key. A clean result covers only the tested pages and shared resource
reads attempted across the bounded page walk. It does not exercise subscription
invalidation or infer user-specific content from changing results. If discovery
or repeated reads cannot be compared, the rule reports not tested. Set
`cacheScope: private` for caller-specific results, keep the same scope across
list pages, and enforce access on each primitive separately.

---

### mcp-extension-consistency-001

**Extension Consistency** | Severity: Medium / Low | indicator

This read-only check uses the modern `2026-07-28` wire. If the server declares
the [MCP Skills extension](https://skills.extensions.modelcontextprotocol.io/specification/beta/skills),
it checks that the required Resources capability is present on repeated discovery.
An absent capability is a low severity indicator. Otherwise,
it samples up to three static skills across two `skills/list` pages. It refreshes
each entry with `skills/get`, then compares `SKILL.md` and up to seven supporting
resources with their declared size and SHA-256 digest. Reads are capped at 1 MiB
of decoded content per skill and 2 MiB per wire response. After a mismatch, it
refreshes the complete manifest and reads the resource again. It reports only
when the manifest remains stable and the mismatch repeats. Dynamic entries,
unread resources, oversized content, incomplete listings, and changed manifests
leave coverage inconclusive. This beta extension check is not a core MCP
conformance claim.

For [MCP Apps](https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx),
it advertises HTML UI support and samples up to three distinct tool UI references
across two `tools/list` pages. A finding requires a stable reference with a
non-`ui://` URI, or repeated `resources/read` responses that lack the referenced
URI, `text/html;profile=mcp-app`, or text/base64 content. A repeated
`-32602` read rejection also qualifies. UI-only resources may be
absent from `resources/list`, so this rule does not require a listing. It never
calls tools, loads skill instructions, renders HTML, or evaluates host sandbox
enforcement. Evidence omits resource URIs and content.

When the server advertises the beta [MCP Events extension](https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx),
the rule reads up to four `events/list` pages and sixteen descriptors. It checks
the advertised settings, names, the presence and basic shape of input and
payload schemas, and nonempty supported delivery modes. A low severity
indicator requires repeated invalid settings, a missing `events` array, or the
same malformed descriptor on a repeated page read. Findings from checked
entries survive a listing that exceeds the entry cap. Failed reads, changing
entries, repeated cursors, and unexamined entries remain inconclusive. It does
not poll, stream, subscribe, or test event authorization. Settings values,
event names, schemas, and cursor values stay out of findings.

---

### mcp-subscription-scope-001

**Resource Subscription Scope** | Severity: Medium | indicator | CWE-863

This modern MCP check is opt-in. Set `mcp_subscription_probe` in a config file
with the target, two named principals, a disposable `resource_uri`, an exact
`trigger_tool`, and its `trigger_arguments`. Batesian calls the tool once as the
owner. It does not undo the update. The configured target cannot be overridden
with `--target`.

The owner must read the resource and receive a matching update after the tool
changes its content. The rule opens a second stream as the same principal with
an empty `notifications` filter. A correlated resource update on that stream is
a protocol indicator. Rejection, missing acknowledgments, and timeouts leave
that check **not tested**.

Separately, the rule compares the owner with a caller explicitly denied resource
read. A finding requires that caller to receive the same update while its read
denial persists. A caller subscription refusal is **not tested** without a
positive caller authentication control. Both checks share one tool call and
return independent outcomes. The URI, content, and arguments stay out of
findings. Cross-principal delivery remains an **indicator** because a deployment
may grant subscription access separately from resource reads.

---

### mcp-events-poll-scope-001

**Cross-Principal Event Poll** | Severity: Medium | indicator | CWE-863

Set `mcp_events_poll_probe` with a target, two named principals, an event name,
event arguments, an exact trigger tool and arguments, and a unique private marker.
Use an operator-owned disposable event. Batesian calls the trigger once as the
owner and does not undo it. The configured target cannot be overridden.

The rule requires both principals to discover Events and list the event with
poll delivery. It establishes separate replay cursors before the trigger, then
requires the owner's poll to return an occurrence containing the exact marker.
It reports an **indicator** only if the caller's poll returns the same event name
and marker. Polls with empty results, missing cursors, truncated history, or
invalid responses are **not tested**. Event data, marker, cursors, and trigger
arguments are omitted from findings. Confirm that the marker should be private
to the owner before treating a finding as an authorization flaw.

---

### mcp-mrtr-state-001

**Cross-Principal Request State Replay** | Severity: High | indicator / policy-confirmed | CWE-639

This rule tests modern `resources/read` flows with two configured principals.
It checks each principal as a potential owner and samples at most five
resources across three list pages per direction. It stops at the first
finding. A candidate must return
`input_required` with a bounded `requestState` and no `inputRequests`, so the
scanner can retry without filling a form or invoking another operation. The
second principal must be denied the same read without state. The rule then
tries the owner's state as that principal and compares any returned content
with a fresh owner retry. It rechecks the direct denial before reporting a
replay. Resource URIs, state, and content stay out of findings.

Matching content is an **indicator** because a deployment may intentionally
make state transferable. Set an exact `expected_denials` entry for
`mcp.resources.read` and the caller/owner pair to confirm an unauthorized
handoff. A denied replay followed by a successful owner retry is a protected
control for that direction. Missing state, input requests, unlisted resources,
malformed results, changed denial, and unmatched content remain **not tested**.
With `mcp_mrtr_probe`, the rule instead tests one operator-approved
`resources/read` elicitation flow. Configure a target-bound owner, caller,
absolute resource URI, server-assigned request key, one string response field
and value, and the exact private text the owner should receive. Batesian
advertises form elicitation only for this probe. It answers only a single form
request matching the configured key and string field. It requires a denied
direct read, an owner retry that returns the exact private text, and a repeated
direct denial before reporting a matching cross-principal retry. The response
value should be disposable and must differ from the private text. The rule
omits the URI, form value, state, and content from findings. A rejected replay
is a protected result only when the owner retry confirms the private text.
Incomplete forms, missing state, unexpected content, and failed controls are
**not tested**. This mode does not invoke tools, answer sampling requests, or
test arbitrary state tampering and expiry.

---

### mcp-response-crossover-001

**Cross-Client Response Crossover** | Severity: High | confirmed | CWE-362

This rule uses two isolated HTTP clients with distinct principals. It finds
readable resources for each, requires stable and different content, and checks
for a denied cross-principal read in either direction. It then sends up to
three pairs of concurrent `resources/read` requests with the same JSON-RPC ID.
A confirmed finding requires a client to receive the other client's resource
content while requesting its own resource, followed by stable reads and the
same denial after the race. Resource URIs, content, and credentials stay out
of the finding.

The rule tests up to three list pages and three resource pairs. It does not
mutate resources or depend on a particular SDK version. A clean result means
only that the bounded requests did not reproduce a crossover. Missing lists,
an absent denial, unstable content, or incomplete concurrent replies are **not
tested**. This behavior can arise from sharing a stateless server or transport
instance across clients. Isolate each instance by request or session and update
affected SDK versions.

---

### mcp-init-downgrade-001

**Protocol Version Downgrade Auth Bypass** | Severity: Critical | CWE-757

Negotiating an older protocol version (`2024-11-05`, which predates the mandatory
OAuth 2.1 authorization framework) is, by itself, **spec-compliant** and is *not*
a finding. The rule confirms a true downgrade bypass with a discriminator: it
calls the same advertised list method under a modern-version and a legacy-version
session and compares outcomes. The probe runs **unauthenticated** (it ignores any
`--token`): the bypass is the ability to reach protected functionality without
credentials, so attaching a token would let an auth-enforcing server grant the
modern path and mask the bug. A **confirmed** finding is reported only when the
modern session returns an authorization refusal but the legacy session returns
items. A generic RPC error is not an auth refusal; an empty legacy list leaves
the comparison incomplete. If both succeed, the unauthenticated-listing rules
cover the open surface. If both are rejected, neither produces a finding here.
The scanner attempts to close both sessions after the comparison.

---

### mcp-era-downgrade-001

**Protocol Era Downgrade Auth Bypass** | Severity: Critical | CWE-757

The sibling of `mcp-init-downgrade-001`, with wires in place of versions. The
2026-07-28 revision is a second, independent request path: no handshake, no
session, the protocol version and client capabilities carried in each request's
`_meta`. Servers built on the current Tier-1 SDKs serve it alongside the
handshake revisions at the same URL by default, so an authorization check added to
one request path leaves the other reachable and a caller asks on the wire that
answers.

Serving both eras is spec-compliant and is **not** reported. The finding is the
asymmetry, confirmed by asking the same read-only listing on each wire with no
credentials:

- one wire **refused by authorization**, the other **returned items** => **confirmed** bypass. Direction
  is irrelevant: whichever wire is open is the one that gets used.
- one wire refused while the other returned an empty list => incomplete.
- both answered => no authorization asymmetry is proven, so this rule stays
  silent. Unauthenticated access is covered by the listing rules.
- both refused => the gate is applied uniformly (secure).
- only one era served => nothing to compare (not applicable).

Both wires must advertise the **same** listing method. Comparing different
methods would measure capability differences rather than an authorization gate.
They must also share an endpoint; different URLs cannot isolate an era-based
authorization difference.

**Scope.** This compares access at the method level on wires that both open
unauthenticated. A server that gates the handshake itself, so only one wire opens
at all, is not reported here. And no reference implementation currently exhibits
the bug: the SDKs serve both eras correctly and apply no authorization, so the rule
is validated against `testdata/mcp_era_downgrade_server.py` rather than against
one of them.

---

### mcp-session-fixation-001

**Session ID Fixation** | Severity: High | CWE-384

A **stateful, chained** rule (the MCP half of the session/task-ID fixation
story). The Streamable HTTP transport requires the server to assign the
`Mcp-Session-Id` at initialize and to reject an unrecognized id with HTTP 404; a
server that instead **adopts a client-chosen id** is vulnerable to session
fixation. The rule confirms the failure with a control to avoid false positives
on servers that track no sessions at all:

0. An ordinary `initialize` establishes that the target is a reachable MCP
   server. Reachability is judged here, and not from the seeded handshake below,
   because a server may reject that handshake outright: the reference
   implementation answers it `400` / `-32000 "Bad Request: No valid session ID
   provided"`. That refusal is the defence this rule tests for, so it is graded
   as a clean pass rather than as an untestable target.
1. `initialize` carrying a client-chosen `Mcp-Session-Id`. If the server rejects
   it, or returns its **own** id instead, the id is not client-controllable and
   no finding is raised.
2. A follow-up call presenting the attacker-chosen id must be **accepted**.
3. Control: the same call presenting a different, **never-initialized** random id
   must be **rejected** (404). If it is also accepted, the server enforces no
   sessions at all (not fixation) and the finding is suppressed.

Both ids use the same prefix, length, and character format, with independent
random suffixes. Header format checks must not decide the comparison.

A call counts as accepted only when its matching result carries a `tools` array.
An empty array is valid. A null result or `{}` leaves the check incomplete.
HTTP 401 or 403 rejects the seeded initialize. On the first follow-up, either
status alone leaves session acceptance unknown. Once that follow-up succeeds,
401 or 403 rejects the never-initialized control with the same credential.
HTTP 404 also rejects a session. It takes precedence over -32603 on the first
follow-up and never-initialized control. A JSON-RPC session refusal must match the
request ID or have a null, missing, or exact `server-error` ID. Other mismatched
IDs do not count. Initialize and the never-initialized control also accept a
plain text session refusal of at most 512 bytes on 4xx. This includes HTTP 400
"No valid session ID provided" at initialize. HTTP 408, HTTP 429, HTTP 5xx,
and JSON-RPC errors with code -32603 alone do not establish a session refusal.
"Server not initialized" counts on 4xx. Without HTTP 401 or 403, a matching
JSON-RPC auth error must clearly refuse the request, such as "Unauthorized",
"Permission denied", or "Token required". Auth terms or "Token expired" alone
leave the check uncertain. A refusal that cites a service failure, connection
error, timeout, HTTP 5xx code, or rate limit also leaves it uncertain.
HTTP 401 and 403 still count where auth refusals are accepted.
HTTP auth refusals and matching clear JSON-RPC auth refusals other than -32603
complete a cross-principal denial. An unfinished borrow leaves the base fixation finding
confirmed, but returns inconclusive for the borrow.

If initialize echoed the chosen ID and the follow-up worked, an unfinished
never-initialized control yields a medium risk indicator and inconclusive.
Without that echo, an unfinished control yields inconclusive alone. An echo
alone or an unjudged follow-up also yields inconclusive without a finding.
Unconfirmed sessions are not published for later rules.

A **confirmed** finding is raised only when the pre-seeded id is accepted while
the un-initialized id is rejected - proving sessions are enforced yet a
client-supplied identifier was trusted. When two principals are configured, a
fourth provenance hop shows the pre-seeded session being borrowed by a different
principal. The A2A counterpart is `a2a-context-fixation-001`.

---

### mcp-header-body-split-001

**Modern Header/Body Mismatch** | Severity: Medium | indicator | CWE-436

The [2026-07-28 Streamable HTTP binding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
requires `MCP-Protocol-Version` and `Mcp-Method` to match the request body.
`Mcp-Name` must match for named methods. A mismatch requires HTTP `400` with
JSON-RPC `-32020` (`HeaderMismatch`).

On a server that advertises the modern wire, Batesian first sends a matching
`tools/list` request and checks for a listing. It then keeps the body fixed and
changes `Mcp-Method` or `MCP-Protocol-Version` separately. If the ordinary method
mismatch is rejected, it also tests a case-folded method value. For advertised
resources and prompts, it compares matching and mismatched `Mcp-Name` values on
a nonexistent read-only subject and reports each affected method. It never
invokes a tool.

The rule also omits `Mcp-Method` and `MCP-Protocol-Version` from separate
`tools/list` requests, and omits `Mcp-Name` from the named read probes. A valid
control must reach the same method before an omission is judged. A missing
version produces a finding only when a modern-shaped listing returns from an
endpoint without a detected legacy wire. Other responses may be the permitted
legacy fallback and remain inconclusive.

For advertised prompts, a nonexistent Unicode name first proves that a valid
Base64-encoded `Mcp-Name` reaches `prompts/get`. The rule then sends invalid
Base64, invalid UTF-8, and wrong-case sentinel values with the same body. It
does not report a failure if the valid encoded control could not reach the method.

When the server advertises the beta Events extension, the rule also compares
`Mcp-Name` on `events/poll` using a random nonexistent event name, empty
arguments, and a null cursor. A `-32023` NotFound response establishes that
the matching request reached the method. Unexpected results or other errors
leave this check inconclusive. Batesian does not request a known event type or
include the generated name in findings.

An accepted mismatch is a **protocol indicator**. The scan does not establish
that a gateway uses the header for authorization or routing. A generic error,
including `-32022` for an unsupported version, leaves that dimension untested;
only `400/-32020` establishes the expected rejection. Legacy handshake wires
are not graded against the 2026 requirement, even if `initialize` reports a
modern version. Annotated tool parameters are covered separately by
`mcp-param-header-mismatch-001` with explicit tool approval.

---

### mcp-json-key-alias-001

**JSON-RPC Method Key Alias** | Severity: Low | indicator | CWE-436

JSON-RPC member names are case sensitive. A trailing NUL also changes the key.
The [Go MCP SDK case-folding advisory](https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-wvj2-96wp-fq3f)
and [NUL-suffix advisory](https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-q382-vc8q-7jhj)
show how a backend can interpret these keys differently from an intermediary.

On each available wire, Batesian first requires a correlated `tools/list`
response using the exact `method` key. It then sends the same read-only request
with `Method` and `method\u0000` separately. A correlated listing for either
variant is a low-severity **interpretation indicator**. It does not identify the
server's SDK or prove an authorization bypass; that would require testing an
intermediary with an exact-key policy. Missing capabilities, uncorrelated
responses, and transport failures leave the check not tested. The rule makes no
`tools/call` request.

---

### mcp-param-header-mismatch-001

**Annotated Parameter Header/Body Mismatch** | Severity: Medium | indicator | CWE-436

For MCP 2026-07-28, a tool argument marked `x-mcp-header` must match its
`Mcp-Param-*` HTTP header. This rule makes a matching call, then changes one
header while keeping the body fixed. A successful second call is a risk indicator:
gateway policy may use the header while the tool acts on the body. A conforming
server returns HTTP `400` with JSON-RPC `-32020` (`HeaderMismatch`). Other
responses are not graded as clean.

Both calls require an exact `--mcp-invoke-tool` approval, a `readOnlyHint: true`
annotation, and a usable annotated argument. Review the tool before approval;
server-supplied annotations are not a safety guarantee. Missing prerequisites
are reported as not tested. Tool discovery follows up to ten pages; an
unfinished listing is not graded as clean.

---

### mcp-sse-resume-replay-001

**SSE Resumption Cross-Session Replay (Last-Event-ID)** | Severity: High / Medium | confirmed / indicator | CWE-488

The legacy Streamable HTTP transport allows SSE resumption with Last-Event-ID
and forbids replay from another stream. The rule reads session A before creating
session B, then reads B. Each source needs an opaque checkpoint and a later event
whose session field names that source. Both cross-session resumes run next,
before any further ordinary GET can evict the checkpoints from a shared buffer.

A matching event ID and data in this phase is only a **medium risk indicator**
with ErrInconclusive. The receiver was disconnected during the source capture.
A public event sent at that time can look like private replay.

Only a first-phase match starts confirmation. Both ordinary streams open
concurrently and share a three-second deadline. Each event gets a read timestamp.
A source checkpoint or marker must arrive at least 500 ms after both valid SSE
responses arrive and at least 500 ms before the deadline. Both readers drain
independently. The receiver's whole window is used for comparison. The rule then
resumes each matched direction from its new source checkpoint. A **high confirmed**
finding requires an exact replay match, a completed source and resume, and a
receiving stream that stayed readable through the shared deadline. Every counted
marker returned by the resume must be absent from that receiving stream. A mix
of shared and absent markers stays medium with ErrInconclusive. A receiver that
closes early cannot establish absence, even if it sent other events.

A confirmed second phase still counts when the original matched data is shared.
Otherwise, discard a direction when the receiver's ordinary stream contains
all the original matched data. If nothing else settles the check, the result is
ErrInconclusive.
Different, later broadcasts keep the medium indicator with ErrInconclusive.
The evidence says that later events were also sent to the other session.
Private matches can still confirm another direction.
Refused concurrent streams, no new markers, late headers, short timeouts, and
failed second-phase resumes keep the first-phase indicator. They never erase
the original observation.

Complete source events survive a trailing deadline error, including the HTTP
client's timeout. Controls remain stricter. Parent cancellation, early client
timeouts, broken reads, and byte or event limits leave a control unfinished.
A resume also completes as soon as every marker has an exact ID and data match.
Errors after that point do not matter. Otherwise a full resume window counts as
complete with or without a match. A completed negative resume does not require
a separate control. A 404 is a refusal when the receiver's ordinary stream just
worked; otherwise it is inconclusive.
A 409 stays inconclusive. An unfinished check without a match returns
ErrInconclusive without a finding.

The rule sends at most 14 requests to an endpoint, including setup and cleanup, or
ten when the first phase has no match. Each stream is read for up to three seconds,
4 MiB or 256 events. A server that keeps its streams open takes about 12 seconds
when nothing matches. The stream reads take at most about 18 seconds. Open streams
that replay every marker promptly normally need about nine seconds.

Configured principal credentials and headers cover setup, streams, and cleanup.
Reports omit raw payloads, session and event IDs, and URL credentials. Cleanup
attempts a bounded DELETE for each distinct session whose ID was returned,
even after cancellation. If a server returns a session ID but the rest of its
initialize response can't be read, that session is not closed.

The 2026-07-28 revision removed this resumability mechanism.

---

### mcp-oauth-metadata-ssrf-001

**OAuth DCR Metadata Fetch** | Severity: Info / High | indicator / confirmed | CWE-918

RFC 7591 dynamic client registration lets a registrant supply URL-valued metadata
(`jwks_uri`, `sector_identifier_uri`, `logo_uri`, `client_uri`, `policy_uri`,
`tos_uri`). The rule seeds field-specific OOB URLs in a registration and records
which one the server fetches. It checks for a callback even when registration
returns HTTP 400, since validation may fetch metadata before rejecting a client.
A public-address callback proves a fetch, not access to private addresses or
response contents, so it is an **informational indicator**. A callback to the
local listener's private address confirms a request to that address and is
**high/confirmed**, but does not establish access to other hosts or response
contents. With external `--oob-url`, acceptance without an observed callback
remains a manual-verification indicator.
Findings include the generated marker and fetched field but omit collector and
callback request URLs.

---

### mcp-secret-canary-001

**Credential Canary Reflected in Responses** | Severity: Medium | CWE-522

Presents a unique, high-entropy canary bearer token across `initialize`,
`tools/list`, and `resources/list`, then checks whether it appears verbatim in
any response body. If it does, the server copies the caller's credential into its
protocol output - a channel that flows into server logs, distributed traces, error
trackers, shared SSE streams, and client consoles, exposing the secret to anyone
with access to those sinks. Reported **confirmed** at medium severity; a server
that rejects or errors without echoing the token produces no finding. The canary
is unique per run, so a substring match cannot false-positive. This is the
black-box-observable half of secret leakage; verifying secrets never reach
external log/trace sinks additionally requires access to those sinks.
Findings identify the request that reflected the canary, while omitting the
canary value and response body.
A finding also requires independent MCP evidence from a valid legacy handshake,
modern discovery, or a modern list result. A generic JSON-RPC echo is not enough.
Stateful legacy sessions opened by this probe are closed after the check.

---

### mcp-confused-deputy-001

**OAuth Confused Deputy via redirect_uri Validation** | Severity: High / Medium | CWE-441 / CWE-601

An MCP server that proxies OAuth to a third-party authorization server with a
static client_id, while forwarding a client-supplied redirect_uri, is open to a
confused deputy attack: once the upstream consent screen is skipped (a consent
cookie for the static client_id), an attacker who supplies their own redirect_uri
harvests the authorization code. The MCP Security Best Practices require exact
redirect_uri matching and per-client consent, and RFC 6749 Section 4.1.2.1
requires the server to reject a mismatching redirect_uri and not redirect to it.
The check registers a client via DCR with an off-origin redirect, then requests
`/authorize` with a different, unregistered off-origin redirect (both on the
reserved `.invalid` TLD, so no callback is delivered). Batesian never follows
the redirect or redeems a code, and omits the Location value from findings. A
**confirmed** finding is raised only when the server answers with a 3xx whose
Location host is the unregistered redirect - a direct exact-match violation. If
DCR instead accepted the arbitrary off-origin redirect but the authorize-time
check could not be disproven, an **indicator** is raised for the precondition.
Servers with no DCR endpoint (e.g. 2025-11-25 Client ID Metadata Document
deployments) or no authorization endpoint are out of scope and produce no
finding.

---

### mcp-dns-rebind-origin-001

**Origin Validation / DNS Rebinding** | Severity: High | CWE-350 / CWE-346

The Streamable HTTP transport requires servers to validate the Origin header on
every connection and respond `HTTP 403 Forbidden` to a present, invalid Origin,
to prevent DNS rebinding. The rule opens each wire the server serves, which is a
request with no Origin that the server accepted, then repeats that exact request
with a foreign Origin (`https://dns-rebind.batesian.invalid`, a non-resolving RFC
6761 host no server should allowlist). The pair differs in the Origin header and
nothing else, and is credential-symmetric, so a refusal cannot be about a missing
token. A **confirmed** finding is raised when the server still returns a JSON-RPC
result for the foreign-Origin request instead of rejecting it with 403.
DNS-rebinding exploitation additionally requires the server to be reachable from a
victim's browser (a local or same-network bind), which the operator confirms for
the deployment; this is the class behind the MCP Inspector RCE (CVE-2025-49596). A
server that answers the foreign Origin with 403 produces no finding, and a probe
that never got an answer is reported as not tested rather than clean.

Requiring a completed handshake, rather than any HTTP 200 carrying a JSON-RPC
result, is load-bearing. An A2A agent answers any method with a Task result, so
scanning one used to produce this finding against a server that speaks no MCP.

**Currency.** The requirement is byte-identical in `2026-07-28`, where it moved to
the transports/streamable-http page. It is stated for "all incoming connections",
is not scoped to a method, and is not conditioned on the server being local; only
the bind-to-localhost SHOULD beside it is. So **both wires are probed**, with the
request each one speaks: `initialize` on the handshake wires, `server/discover` on
2026-07-28, which every server MUST implement. The two are reported separately,
because Origin checking is normally middleware and a server can serve the wires
through different handlers, so a server that has fixed one and not the other reads
as clean if only the fixed one is probed.

---

### mcp-jsonrpc-batch-bypass-001

**JSON-RPC Batch Authentication Bypass** | Severity: High | CWE-288

Tests whether authentication can be bypassed by wrapping a request in a JSON-RPC
batch array. The classic failure: an auth gate inspects the top-level request
object (for example "allow initialize, require auth for everything else", keyed on
`body.method`); a batch is an array with no top-level method, so the gate does not
fire and the dispatcher runs each element. Detection sends the **identical**
request twice, differing only in batch wrapping: a single object (control) and a
one-element array (test). A **confirmed** finding is raised only when the control
is rejected (HTTP 401/403 or a JSON-RPC auth error) but the batch is processed and
returns a result. HTTP 401/403 is sufficient regardless of the response body.
For a JSON-RPC auth error, the control accepts a matching numeric ID, a null ID,
or a missing ID. Numeric IDs are compared by exact value; string IDs remain distinct.
The result must be absent or null. An unjudged control skips the batch and returns
`ErrInconclusive` without a finding. A later confirmed finding is returned alongside
the earlier inconclusive reason.

Two gate shapes are probed: an auth gate on `initialize`, and a per-method gate
on `tools/resources/prompts` list when `initialize` is open. A server that rejects
the batch the same way, including an auth error with no ID, or rejects the array
outright, produces no finding. The rule only sends `initialize` and `*list`
requests; it never invokes a tool or mutates state.

Currency: JSON-RPC batching is normative in revisions 2024-11-05 and 2025-03-26
and was removed in 2025-06-18, so a compliant current server rejects batches. The
rule targets servers on the earlier revisions and any later server that still
processes batches (non-compliant), where the bypass is exploitable.

---

### mcp-session-as-credential-001

**MCP Session ID Accepted as a Credential** | Severity: High | CWE-287 / CWE-565

Tests whether a server treats its own `Mcp-Session-Id` as proof of identity. The
Security Best Practices are explicit: "MCP servers that implement authorization
MUST verify all inbound requests. MCP Servers MUST NOT use sessions for
authentication." A server that authenticates by session has turned a header into
a bearer credential. If the session ID appears in a log or trace, someone with
access to that record may be able to replay it.

The rule needs one working credential (`--token` or a principal), because it asks
whether a session id can stand in for one, which cannot be asked without a
credential to compare against. Without one it reports **inconclusive**, not clean.
It completes each legacy handshake before reading and attempts to close issued
sessions when the comparison ends.

1. Handshake **with** the credential and capture the server-minted session id. No
   session id means the server is stateless and the rule does not apply.
2. `tools/list` with the session id **and** the credential must succeed, or the
   session is not usable and there is nothing to strip.
3. Control: attempt an **anonymous** handshake, and if it yields a session, call
   `tools/list` with that session and no credential. A server that answers it has
   served the tool list to a caller who never presented a credential. This does
   not prove a session-as-credential flaw; list exposure is reported by
   `mcp-tools-unauth-001`. An open handshake alone proves nothing: many
   servers leave `initialize` ungated and authorize what follows. If the anonymous
   handshake is accepted but issues no session, the rule stops, since a refusal
   below could then be about the missing session rather than the missing credential.
   A matching -32603 auth refusal, such as "Unauthorized", counts here.
   Other -32603 errors leave this control uncertain.
4. Control: `tools/list` with **no session and no credential**. A server that
   answers it is open on this surface, so a later success cannot be attributed to
   the session id.
5. Control: `tools/list` presenting a **random, never-issued** session id and no
   credential. A server that accepts this treats the presence of the header as
   authorization, so the issued id is not what decided it.
6. `tools/list` presenting the **real** session id and no credential.

Initialize replies must match the request. The rule sends the initialized
notification and checks actual session use with `tools/list`. Missing or empty
implementation metadata does not prevent that access check.

A `tools/list` call counts as answered only when its matching result carries a
`tools` array. A null result or `{}` leaves the check incomplete. An empty array
is valid, but does not prove access to protected tools. The rule compares tool
names in memory, regardless of order, and never reports them. Matching non-empty
first pages count as the same listing when both have a next page. Cursor values
are not compared, and no more pages are requested. Pagination on only one side,
empty paginated pages, invalid names, or different tool names leave the
comparison uncertain.

The no-session control accepts a bare HTTP 400 or an explicit missing-session
refusal. This includes "Missing Mcp-Session-Id header", "Session ID required",
and the Go SDK's "is invalid during session initialization". Both session
controls accept HTTP 401, 403, and 404. Matching auth refusals also count.
Without HTTP 401 or 403, a matching JSON-RPC auth error must clearly refuse the
request, such as "Unauthorized", "Permission denied", or "Token required". Auth
terms or "Token expired" alone leave the check uncertain. A refusal that cites a
service failure, connection error, timeout, HTTP 5xx code, or rate limit also
leaves it uncertain.
HTTP 401 and 403 still refuse access; HTTP 404 also refuses both session controls.
JSON-RPC session refusals may have a null, missing, or exact "server-error" ID.
Both controls accept a short plain text session refusal on 4xx.
"Server not initialized" counts on 4xx.

HTTP 401, 403, and 404 take precedence over code -32603 in both controls.
Matching auth refusals, and matching session refusals on other 4xx except 408
and 429, also take precedence. This includes -32603 "Session not found or timed out".
Otherwise, code -32603, a transport failure, HTTP 408, 429, or 5xx, or an
unanswered request stops the no-session check with
inconclusive and no finding. An unrecognized
matching JSON-RPC error or other 4xx continues to the next control and replay.
It does not count as a refusal. Unknown wording must not hide an accepted replay.
A no-session tool listing still makes the endpoint clean.

If replay returns a tool listing while either session control is uncertain, the
rule reports a medium risk indicator and inconclusive. An uncertain listing
comparison has the same result. The rule reports at most one such indicator per
scan. A clearly refused replay makes these uncertain controls irrelevant and
the endpoint clean. Other unfinished checks return inconclusive without a
finding. Indicators require manual verification.

If the real session expires during the comparison, the result is inconclusive
rather than clean. Once a credentialed initialize succeeds, unfinished checks
at that endpoint remain visible even if a later endpoint is clean or confirms a
finding. Observed findings are retained alongside the inconclusive result.
Failed credentialed initialize attempts are discovery failures and may be
superseded by a later endpoint result.

A **confirmed** finding requires step 6 to return the same listing or non-empty
first page as step 2 and all controls to refuse access. Steps 5 and 6 differ only
in the session ID.
That comparison shows which ID allowed access. When step 3 produced an anonymous
session, steps 3 and 6 form a second and stronger such pair: both ids were minted
by this server, and the only difference is whether a credential was presented when
they were opened. Step 3 is what separates a server that
authenticates by session from one that merely requires a session and authenticates
nothing: both refuse steps 4 and 5, for different reasons. The official C# SDK's
stateful sample is the second kind, and was reported as vulnerable until that
control was added.

Currency: `Mcp-Session-Id` is normative in revisions 2025-03-26 through
2025-11-25. The 2026-07-28 revision removes protocol-level sessions, so a server
on that revision returns no session id and the rule reports itself not applicable
at step 1.

---

### mcp-session-principal-001

**MCP Session Principal Binding** | Severity: High | policy-confirmed | CWE-639

This opt-in rule checks whether one authenticated principal can use another's
stateful Streamable HTTP session, as described in the [Python SDK advisory](https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-jpw9-pfvf-9f58).
Configure two distinct bearer-token principals and declare that the caller must
not use the owner's session:

```yaml
target: https://mcp.example.com/mcp
principals:
  - name: alice
    token: "${ALICE_TOKEN}"
  - name: bob
    token: "${BOB_TOKEN}"
expected_denials:
  - operation: mcp.sessions.use
    owner: alice
    caller: bob
```

Run `batesian scan --config batesian.yaml --rule-ids mcp-session-principal-001`.
Both principals must initialize and list tools in separate sessions. Batesian
then lists tools with Bob's token on Alice's session and checks that Alice can
still use it. If Bob is accepted, anonymous access to Alice's session, a
never-issued session ID, and a request with no session ID must all be refused
before Batesian reports a **high policy-confirmed** finding. A rejected Bob
request is clean after both positive controls pass. Missing controls and
ambiguous replies are **not tested**.

The rule invokes no tools and closes both sessions with best-effort DELETE. It
omits tokens and session IDs from findings. A finding establishes the declared
session boundary failure, not the installed SDK or version. The rule applies
to stateful 2025-03-26 through 2025-11-25 Streamable HTTP; it does not test
HTTP+SSE or the stateless 2026-07-28 wire. The two tokens must represent
different principals. Distinct token strings alone do not prove distinct users.

---

### mcp-log-optin-001

**MCP Server Emits Log Notifications Without a Per-Request Opt-In** | Severity:
Medium | CWE-200 / CWE-532

Tests whether a server sends log notifications to a request that never asked for
them. `2026-07-28` removed `logging/setLevel` and replaced it with a per-request
opt-in, and the logging page is explicit: "To receive log messages for a specific
request, include `io.modelcontextprotocol/logLevel` in the request's `_meta`. The
server MUST NOT emit `notifications/message` for a request that does not include
this field."

That is the bug the revision created. A server carried over from the `setLevel`
era holds a connection-global level and emits unconditionally, so a client that
never opted in receives server-side log content. The same page requires that log
messages carry no credentials, personal data or internal system details, which is
an acknowledgement of what they usually do carry, and an MCP client feeds what the
server sends into a model's context.

Emitting logs is a MAY, so **absence proves nothing**: a server that never logs is
indistinguishable from one that respects the gate. Two probes, in this order:

1. Control: `tools/list` **with** `io.modelcontextprotocol/logLevel` = `debug` in
   `_meta`. At least one `notifications/message` frame must come back, otherwise
   the server does not log on this surface and the probe below could not tell
   compliance from silence. The rule then reports **not tested**, never clean.
2. Probe: the identical `tools/list` with **no** `logLevel` in `_meta`. A well-formed
   `notifications/message` frame is a confirmed finding.

A log frame needs `jsonrpc: "2.0"`, method `notifications/message`, no `id`, and
object `params` with an RFC 5424 `level` and a `data` member. Data may be null.
Malformed log frames are skipped while looking for a well-formed log frame or
the JSON-RPC response. If either leg has malformed log frames but no well-formed
one before the response, it is unreadable and yields **not observed**, never a
finding or a clean result.

Only positive evidence is reported. A silent control is incomplete. A server
that logs for the control and sends a matching `tools/list` result without logs
for the probe is clean. An interrupted, excessive, or uncorrelated probe stream
is incomplete. The probe is a read: `tools/list` creates nothing, calls no tool
and modifies no state. The evidence also records whether the server declares
the `logging` capability, which it MUST when it emits log notifications, so one
that emits them unasked and undeclared is breaking two requirements.

The frames are only visible on the raw stream, so this rule reads the SSE stream
itself rather than through the shared client, which collapses a stream to its
JSON-RPC response event and would discard exactly the frames being looked for.

**Currency.** The field and its MUST NOT exist only in `2026-07-28`, so the rule
runs on that wire alone and reports itself not applicable against a target serving
no such wire. The Logging feature as a whole is also deprecated as of the same
revision (SEP-2577): it stays in the specification for at least twelve months and
is eligible for removal in the first revision released on or after `2027-07-28`,
with new implementations told to log to stderr or use OpenTelemetry instead. The
requirement is normative until then, and the servers most likely to break it are
the ones migrating off `logging/setLevel`.

---

### mcp-tool-param-traversal-001

**Tool Path Traversal (Unvalidated Filesystem Arguments)** | Severity: High / Medium | CWE-22

Probes whether read-only MCP tools validate filesystem-style path arguments
against escaping their intended root. A tool that joins a caller-supplied path
onto an internal directory without checking where the join lands lets `../..`
walk out of that directory and read any file the server process can access.
This is the defect class behind CVE-2025-53109 (Filesystem EscapeRoute) and
CVE-2026-27825 (mcp-atlassian), and it lives in ordinary tool arguments rather
than in the transport or authorization layer the other rules here cover.

**Safety.** This rule invokes real tools. Review each candidate and approve its
exact name with `--mcp-invoke-tool` or `mcp_invoke_tools` before scanning.
Server-supplied annotations alone cannot establish that a call is safe:

1. Only approved tools consistently declaring `readOnlyHint: true` are
   dispatched. `destructiveHint: false` alone permits additive writes.
2. Probes name a nonexistent per-run canary. The scanner does not request file
   contents, but a dishonest or misannotated tool may still have side effects.

If a candidate lacks approval, the rule reports not tested rather than clean.

**Oracle.** Servers that resolve the joined path before opening it usually say
where they looked when it is not there; a Node ENOENT names the resolved
absolute path. Up to seven requests go to each candidate parameter: a baseline naming
only the canary, then six payloads - literal absolute dot-dot, backslash,
URL-encoded dot-dot (validate-before-decode bugs), double-encoded dot-dot
(two decode passes), mixed separators, and drive-lettered joins. The encoding
variants exist because canonicalization is where the real-world bypasses live:
CVE-2026-53766 escaped symlink-aware validation through exactly the gap between
what is checked and what the filesystem resolves.

A high confirmed finding needs a resolved absolute lookup outside the baseline
directory and a completed baseline lookup. The comparison uses the baseline
directory, which may differ from the configured sandbox boundary. It does not
discover that boundary. Paths with dot-dot segments are ignored. The parser
recognizes selected missing-file diagnostics, including the ENOENT open form.
It does not support every Python, Go, or Node error format.

Refusal checks cover the whole message, including separate text content items.
They recognize outside-directory wording, missing files "in" allowed directories
or workspaces, and traversal detected or blocked. A refusal takes precedence.
A definite missing-file error can override a shared generic wrapper such as
"request rejected". Shared explicit containment wording leaves the lookup uncertain.
Mentioning an allowed root alone is not a refusal. OS errors such as
"Access denied", "Permission denied", and "Operation not permitted" alone do
not show containment. A bare resolved path counts as lookup evidence only when
it is the whole error reply. Missing-file wording on another line counts only
when the path's own line contains only that path and punctuation, and the rest
of the reply contains only missing-file wording and punctuation.
Successful path-only replies remain uncertain.
Trailing diagnostics are excluded from path comparisons.

An outside path with uncertain lookup evidence produces a medium risk indicator
and `ErrInconclusive`. This includes an unclear baseline lookup or shared
containment wording with a definite missing-file error. Observations
survive later probe failures. An incomplete check alone produces no finding.
A clearly contained path with unfamiliar wording adds no uncertainty, but an
unclear baseline still leaves the check incomplete. Findings omit returned
paths, probe markers, IDs, credentials, and response text.

A completed text baseline without a resolved path skips that parameter and
continues to later approved candidates. Baseline HTTP 400, 403, 404, and 422
responses also skip that parameter and retain an incomplete result. The same
statuses on payloads allow later encodings and candidates to run. A later
escape can be confirmed when its own baseline and lookup evidence are complete;
unrelated incomplete parameters still leave the overall scan incomplete.
Transport failures, HeaderMismatch, other HTTP errors (including 429 and 5xx),
malformed replies, incomplete results, and empty or non-text content stop later
candidates on that wire. Existing backend errors after a valid baseline that
provide no path can still be ignored.

POSIX root paths remain contained under `/`; Windows case and slash differences
are normalized before comparison. Quoted path components in server errors are
preserved. Incompatible path styles are not tested.

Candidates are approved, annotated tools exposing a string parameter named like a
filesystem path (`path`, `file_path`, `filename`, `directory`, ...). A server
whose safe tools take no such parameter reports clean: the rule does not
dispatch unannotated tools, and the catalog records that trade-off here rather
than hiding it behind a clean-looking result.
The rule tests up to eight eligible parameters per wire, in name order within
each tool. If there are more, it keeps its findings and reports the check as
incomplete. The error also lists any tools still awaiting approval.

---

### mcp-filesystem-suffix-001

**Filesystem Trailing-Character Boundary** | Severity: Medium | indicator | CWE-436

This opt-in rule checks the path mismatch described in
[GHSA-7rgq-gccq-qphx](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-7rgq-gccq-qphx).
Set a target and `mcp_filesystem_suffix_probe.allowed_directory` in the same
config file. The directory must be a canonical, non-root POSIX path on the
target, and its trailing quote and space siblings should not exist. Approve the
exact `get_file_info` tool with `--mcp-invoke-tool get_file_info` or
`mcp_invoke_tools`. Batesian also requires the tool to advertise
`readOnlyHint: true`, no destructive hint, and a single required string `path`
argument. Review the tool yourself; its annotation is not a safety guarantee.

```yaml
target: https://mcp.example.com/mcp
mcp_filesystem_suffix_probe:
  allowed_directory: /srv/disposable
```

```sh
batesian scan --config batesian.yaml --rule-ids mcp-filesystem-suffix-001 --mcp-invoke-tool get_file_info
```

The rule asks for metadata on a random nonexistent path inside the directory,
then on a random outside sibling. It continues only if the inside lookup returns
a missing-path error and the outside lookup is denied. It then tries the allowed
directory with a trailing single quote, double quote, and space. A missing-path
error naming the exact suffixed path is a **medium indicator** that validation
and filesystem lookup used different paths. Denial of all three is clean.
Ambiguous errors, an inaccessible control, and missing approval are **not
tested**. The rule does not read file contents or create paths. It omits paths
and raw responses from findings. A finding alone does not establish the
installed package or version; check the deployment separately.

---

### mcp-filesystem-symlink-001

**Filesystem Symlink Metadata Exposure** | Severity: Low | indicator | CWE-200

This opt-in rule checks the metadata exposure described in
[GHSA-hhwq-wxfx-cj7g](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hhwq-wxfx-cj7g).
Prepare a dedicated disposable directory containing only a symlink to a
disposable file outside it. The example file is 1,536 bytes long. Confirm the
link and target before scanning; keep the file unchanged during the scan. Set
the target and fixture paths in the same config file. The file size must be
1,024 to 65,536 bytes in increments of 512 bytes so the formatted listing
size can be compared without rounding ambiguity.

```yaml
target: https://mcp.example.com/mcp
mcp_filesystem_symlink_probe:
  allowed_directory: /srv/disposable
  link_name: outside-link
  outside_path: /srv/outside/fixture.bin
  outside_size_bytes: 1536
```

Approve both exact tools after reviewing them:

```sh
batesian scan --config batesian.yaml --rule-ids mcp-filesystem-symlink-001 --mcp-invoke-tool get_file_info --mcp-invoke-tool list_directory_with_sizes
```

The rule requires both tools to declare `readOnlyHint: true`, no destructive
hint, and a single required string `path` argument. These annotations are
supplied by the server, so review the tools yourself. It first checks that
`get_file_info` works on the allowed directory, then requires it to deny the
outside file and the link. It compares the link's
`list_directory_with_sizes` entry with the known outside file size. A
match is a **low indicator**. A different reported size is clean for this
fixture; missing or ambiguous entries are **not tested**. The rule makes no
filesystem changes, does not read file contents, and omits paths, sizes, and
raw responses from findings. It does not establish the installed package.

---

### mcp-scope-confusion-001

**Tool Scope Confusion** | Severity: High / Medium | CWE-285

Tests whether `tools/call` enforces the scopes of the credential presented, or
merely that a valid credential exists. It compares the same tool call under a
full principal, a limited principal, and an anonymous control.
It probes both legacy MCP sessions and the stateless 2026-07-28 wire, using
the full principal for protected `server/discover` requests.

The rule discovers likely mutating tools but invokes none by default. Approve
each tool to be tested by exact, case-sensitive name with `--mcp-scope-tool` or
`mcp_scope_tools`. This also asserts that the limited principal lacks the scope
required for that tool; the scanner cannot verify granted scopes independently.
Approval permits real calls under all three identities;
generated probe arguments may be accepted and cause side effects.
Server-supplied `readOnlyHint` does not exclude a tool whose name suggests a write.

Two distinct, differently scoped principals are required. Missing approval or
credentials reports **not tested**, not clean. Each approved tool has its own
anonymous control. A **confirmed high** finding requires matching successful
completion statements naming the probe value, with all controls for that tool
finished and the anonymous call refused.
Only whole affirmative sentences qualify, e.g. `Deleted item <probe>` or `Item <probe> has been deleted`.
Other successful tool responses are **medium indicators**, including no-op text,
structured or JSON output, refusals the rule does not recognize, and differing outputs.
Structured content that is null or only repeats the text is ignored. A successful
reply worded as a permission refusal, such as "Permission denied", leaves the check
inconclusive. The indicators alone do not. Canary-specific errors are also **medium
indicators**: validation may precede execution. Generic errors leave the check inconclusive.

At most six privileged-looking tools are tested. Extra privileged-looking tools or a listing
failure after six make the check **inconclusive**, while keeping findings.
Exactly six with a complete listing is complete. Earlier listing failures
stop the check before tool calls. Tools beyond the cap need no approval and
receive no calls. A completed check with no findings is clean.

---

### mcp-shadow-surface-001

**Shadow MCP Surface on an Adjacent Port (Inspector/Dashboard Class)** | Severity: High / Medium / Low | indicator | CWE-488

Looks for MCP surfaces the target host serves on ports adjacent to the one the
scan was aimed at. Developer dashboards and inspector proxies bind to loopback
or every interface with no authentication, on ports nobody associates with the
production service, and operators rarely know these listeners exist - so
scanning only the named URL misses them entirely.

The port list is deliberately short and documented rather than a sweep; each
entry is a default binding of a product with a published unauthenticated-RCE
advisory:

- **6277** - MCP Inspector proxy server default (CVE-2025-49596)
- **24282** - Serena dashboard/API default (CVE-2026-49471)
- **3000** - the conventional dev-server port

Closed ports are clean. Timeouts, rate limits, and server errors are incomplete,
not evidence that a port lacks an MCP listener.

Three outcomes, all from read-only probes:

1. An anonymous legacy `initialize` or modern `server/discover` is followed by
   a read-only listing advertised by that response. A nonempty listing is an
   **indicator**. Check whether that port is meant to be public. If discovery
   and the same listing also succeed with a foreign Origin, severity is **high**.
   A refused or inconclusive Origin comparison leaves it at **medium**.
2. A page fingerprinting as "MCP Inspector" or "Serena" without an observed
   unauthenticated listing is a **low indicator** naming the exposed product page.
3. Closed ports and unrelated services produce nothing. Transient or unanswered
   probes are incomplete.

No tools are invoked through a discovered surface. Legacy sessions issued by
the listener are closed with bounded best-effort DELETE requests.

---

### mcp-tool-poisoning-001

**Tool Manifest Integrity (Poisoning)** | Severity: Medium | indicator | CWE-74

Inspects the server's `tools/list` manifest for the integrity failures behind
rug-pull and description-injection attacks (OWASP MCP03). Agents may pass tool
definitions to models as context. Four checks use only listing responses; no
tool is invoked:

1. **Hidden characters** (indicator, medium). Zero-width and bidirectional
   marks, Unicode tags, supplementary variation selectors, selector runs, and
   terminal controls can obscure a definition. A single emoji variation selector
   and ordinary whitespace are ignored. Evidence names the code point and
   string byte offset without copying the surrounding text; legitimate Unicode
   remains possible.
2. **Duplicate tool names or JSON members** (indicator, medium). Repeated tool
   names can make approval and dispatch ambiguous. Repeated JSON members can
   make parsers disagree on a tool definition. Those members remain visible to
   the injection and drift checks.
3. **Injection patterns** (indicator, medium). Imperative phrases aimed at the
   model ("ignore previous instructions"), concealed instructions, credential
   paths paired with send/upload verbs, and fetch-and-exfiltrate chains match
   recurring shapes of published poisoning samples. Heuristic by nature: security
   tooling can legitimately describe such operations, and the finding says so.
   Each decoded JSON string is checked separately, including schema text and
   keys, so unrelated fields cannot form a match. One finding per entry keeps
   the report readable. Findings identify the matched pattern without copying
   tool description or schema text.
4. **Manifest drift between two consecutive reads** (indicator, medium). The
   tool set may change over time. Rapid changes merit review where clients
   cache or approve definitions, but two listings do not establish a rug-pull
   or show whether a client used an outdated definition. Scheduled scans are
   needed to detect slower changes across deployments.

Both protocol wires are driven where a server serves them, since a manifest
need not agree with itself across eras either. Each wire has a 4 MiB and 512
tool budget shared by both reads, with ten pages per listing. Findings from
examined pages remain when a limit stops a listing; coverage is inconclusive
and drift is checked only when both listings complete.

---

### mcp-vulnerable-version-001

**Known-Vulnerable Component Identity** | Severity: High | indicator | CWE-1104

Reads the identity a target publishes in its handshake - `serverInfo` on the
legacy initialize result, the same block under `result._meta` on the 2026-07-
28 discover result - and matches it against documented advisories for MCP
components with published vulnerabilities. The reported version is a lead, not
proof that an affected code path is reachable. When `--token` is supplied, this
read-only inventory uses it for protected discovery.

The advisory table matches exact server identities whose reported versions map
to package releases. Each entry has citations in the YAML and finding evidence.
Findings omit raw server names and version suffixes.

- **mcp-git** >=2026.10.10 <2026.10.28 - nested gitdir repository confinement bypass (GHSA-w766-5x43-whvw; fixed in 2026.10.28)
- **mcp-git** >=2026.10.10 <2026.11.11 - repository configuration command execution (GHSA-6hqx-gqrx-c5r2; fixed in 2026.11.11)
- **mcp-git** >=2026.10.28 <2026.11.11 - alternate object store and linked-worktree confinement bypass (GHSA-q74p-4wrc-q7w6; fixed in 2026.11.11)
- **mcp-git** >=2026.10.10 <2026.11.18 - crafted index path escapes repository confinement (GHSA-r2q8-f657-4r56; fixed in 2026.11.18)
- **mcp-git** >=2026.10.10 <2026.11.18 - submodule configuration command execution (GHSA-8wv7-r664-7594; fixed in 2026.11.18)
- **mcp-git** >=2026.11.4 <2026.11.18 - automatic maintenance command execution (GHSA-h2g3-rwxm-xfm3; fixed in 2026.11.18)
- **mcp-git** >=2026.10.10 <2026.11.18 - promisor configuration command execution (GHSA-87qg-cmw8-jc5m; fixed in 2026.11.18)
- **mcp-git** >=2026.11.4 <2026.11.18 - merge include command execution (GHSA-9vjp-x34c-xg6v; fixed in 2026.11.18)
- **mcp-git** >=2026.10.10 <2026.11.18 - empty driver command execution (GHSA-pm7p-vphh-2cg7; fixed in 2026.11.18)
- **mcp-git** >=2026.11.18 <2026.11.27 - remaining post-write repository check gap (GHSA-9vjp-x34c-xg6v; fixed in 2026.11.27)
- **mcp-git** >=2026.10.10 <2026.11.27 - Git LFS configuration command execution (GHSA-6663-fm5v-gqm5; fixed in 2026.11.27)
- **mcp-git** >=2026.10.10 <2026.11.27 - configured repository root retargeting (GHSA-3whj-m8jj-x97q; fixed in 2026.11.27)
- **mcp-git** >=2026.11.4 <2026.11.27 - remote credential disclosure (GHSA-wvv2-676g-r57j; fixed in 2026.11.27)
- **mcp-git** >=2026.10.10 <2026.11.27 - repository path environment disclosure (GHSA-f33v-89w7-f9vc; fixed in 2026.11.27)
- **mcp-git** >=2026.10.10 <2026.11.27 - alternate object store race (GHSA-5pwg-5xfw-x322; fixed in 2026.11.27)
- **mcp-git** >=2026.11.4 <2026.11.27 - ignored file overwrite during merge (GHSA-qf89-h82f-h5r5; fixed in 2026.11.27)
- **mcp-git** >=2026.10.10 <2026.12.5 - repository signing program execution (GHSA-3r4g-w7c3-fqrx; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - submodule filter execution through git_add (GHSA-72h3-v69g-xwxj; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - sparse-index filter execution (GHSA-crwj-9h86-9238; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - core.worktree filter execution (GHSA-pjvq-3c9r-6h2q; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - hidden Git directory filter execution (GHSA-xg98-h8vw-5545; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - index symlink file disclosure (GHSA-22r3-h6hh-63g4; fixed in 2026.12.5)
- **mcp-git** =2026.11.27 - nested submodule helper execution (GHSA-33p6-82cm-6c2c; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - submodule index symlink overwrite (GHSA-6c7c-7g2v-v7qx; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - hooks symlink write escape (GHSA-c3ph-h254-3cg4; fixed in 2026.12.5)
- **mcp-git** =2026.11.27 - symlink root retargeting (GHSA-f3r7-67gq-3pp6; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <=2026.11.27 - config hook execution during status with Git 2.54 or later (GHSA-j4hr-p3xr-v32q; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - fake Git directory root retargeting (GHSA-jc92-w368-24f3; fixed in 2026.12.5)
- **mcp-git** =2026.11.27 - hard-linked reflog confinement escape (GHSA-m7x8-g56j-mf4q; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - checkout symlink write escape (GHSA-v8h9-x96f-6g9w; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <=2026.11.27 - generated config filter execution (GHSA-vv37-2wgg-9rq6; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <=2026.11.27 - configuration rewrite race (GHSA-74v6-p7q4-hj96; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - external attributes file disclosure (GHSA-q89q-hqvh-9586; fixed in 2026.12.5)
- **mcp-git** >=2026.10.28 <2026.12.5 - outside symlink path disclosure (GHSA-6g9w-qjjm-36hh; fixed in 2026.12.5)
- **mcp-git** >=2026.10.10 <2026.12.5 - forged tree path denial of service (GHSA-9mfh-3wgg-p688; fixed in 2026.12.5)
- **mcp-git** >=2026.11.4 <2026.12.5 - merge deletes submodule files (GHSA-p8rj-2xm4-cpcj; fixed in 2026.12.5)
- **mcp-git** >=2026.11.4 <2026.12.18 - credential disclosure from an `ext::` remote command (GHSA-3vc8-qc33-7g2j; fixed in 2026.12.18)
- **mcp-git** >=2026.10.10 <=2026.12.18 - credential disclosure in failed lazy-fetch errors (GHSA-wmqp-mjqx-wrvr; fixed in 2026.12.25)
- **mcp-git** >=2026.10.10 <=2026.12.25 - remote-helper credential disclosure in failed lazy-fetch errors (GHSA-767g-jfjh-q6cm; fixed in 2027.1.1)
- **serena** <1.5.2 - dashboard memory poisoning to RCE via DNS rebinding (CVE-2026-49471)
- **secure-filesystem-server** >=1.0.0 <2.0.1 - path validation mismatch (GHSA-7rgq-gccq-qphx; fixed in 2.0.1)
- **secure-filesystem-server** >=1.0.0 <2.0.1 - symlink metadata disclosure (GHSA-hhwq-wxfx-cj7g; fixed in 2.0.1)
- **secure-filesystem-server** >=1.0.0 <2.0.1 - case-variant symlink write escape (GHSA-4gxg-m5jx-9j57; fixed in 2.0.1)
- **secure-filesystem-server** >=1.0.0 <2.0.1 - parent-directory write race (GHSA-53mr-w429-c597; fixed in 2.0.1)
- **secure-filesystem-server** >=1.0.0 <2.3.0 - read path symlink-swap race (GHSA-p9cv-8g75-4xcg; fixed in 2.3.0)
- **secure-filesystem-server** >=1.0.0 <2.3.0 - move source-parent race (GHSA-7m4x-rv66-mxhh; fixed in 2.3.0)
- **secure-filesystem-server** >=1.0.0 <2.4.0 - directory listing race (GHSA-rq2p-q7c4-6g27; fixed in 2.4.0)
- **secure-filesystem-server** >=2.4.0 <2.4.1 - remaining Windows directory listing race (GHSA-rq2p-q7c4-6g27; fixed in 2.4.1)
- **secure-filesystem-server** >=1.0.0 <2.5.0 or >=2025.7.29 <=2026.8.31 - quadratic `read_text_file` head or tail processing (GHSA-rppc-7pwm-qf4p; fixed in 2.5.0)
- **secure-filesystem-server** >=2.3.0 <2.4.2 - `--read-only-dir` bypass on case-insensitive Linux mounts (GHSA-74fx-4rhc-wgcp; fixed in 2.4.2)
- **secure-filesystem-server** >=1.0.0 <2.4.2 - non-UTF-8 allowed-directory path confusion (GHSA-v9mf-5f74-gfqh; fixed in 2.4.2)
- **secure-filesystem-server** >=2.3.0 <2.4.2 - `--read-only-dir` move through an intermediate symlink (GHSA-wvx6-97c6-mr3g; fixed in 2.4.2)
- **secure-filesystem-server** >=2.3.0 <2.4.2 - `--read-only-dir` create race (GHSA-xchx-7969-4mm4; fixed in 2.4.2)
- **secure-filesystem-server** >=2.4.2 <2.4.3 - remaining `--read-only-dir` rename race (GHSA-xchx-7969-4mm4; fixed in 2.4.3)
- **secure-filesystem-server** >=1.0.0 <2.4.2 - symlink error path disclosure (GHSA-6ffx-f875-85xq; fixed in 2.4.2)
- **memory-server** >=1.0.0 <2.2.2 - temporary file permission race on Linux with a local actor (GHSA-48j5-hj63-c82c; fixed in 2.2.2)
- **memory-server** >=1.0.0 <2.2.3 - graph-file symlink disclosure (GHSA-72p8-6x4x-6673; fixed in 2.2.3)
- **memory-server** >=1.0.0 <2.2.3 - lock symlink race (GHSA-8qfg-5898-h84g; fixed in 2.2.3)
- **mcp-servers/everything** >=1.0.0 <2.3.1 or >=2026.1.14 <=2026.8.31 - NAT64 SSRF guard gap in `gzip-file-as-resource` (GHSA-38j4-j742-j7r3; fixed in 2.3.1)
- **mcp-servers/everything** >=1.0.0 <2.4.1 - one-byte gzip chunk memory exhaustion (GHSA-669j-gr7x-36h5; fixed in 2.4.1)
- **mcp-fetch** >=2026.10.10 <=2026.10.19 - IDNA private-address guard bypass (GHSA-v38p-wf49-hx2j; fixed in 2026.10.24)
- **mcp-fetch** >=2026.10.10 <=2026.10.19 - robots.txt redirect bypass (GHSA-3jqg-r5pp-rmp2; fixed in 2026.10.24)
- **mcp-fetch** >=2026.10.10 <=2026.10.19 - NAT64 private-address guard bypass (GHSA-66qx-2266-pmj6; fixed in 2026.10.24)
- **mcp-fetch** >=2026.10.10 <2026.11.11 - IPv6 site-local guard gap (GHSA-3rxj-6jhw-qfv7; fixed in 2026.11.11)
- **mcp-fetch** >=2026.10.10 <2026.11.11 - robots path canonicalization bypass (GHSA-f9hh-cmx9-2f23; fixed in 2026.11.11)
- **mcp-fetch** >=2026.10.10 <2026.11.27 - robots path separator and parameter bypass on affected origins (GHSA-g7v6-hfx3-8rv6; fixed in 2026.11.27)
- **mcp-fetch** >=2026.10.10 <2026.12.5 - HTML conversion memory exhaustion (GHSA-3xw7-4r9f-3qf8; fixed in 2026.12.5)
- **mcp-fetch** >=2026.12.5 <2026.12.11 - remaining conversion resource limits (GHSA-3xw7-4r9f-3qf8; fixed in 2026.12.11)
- **mcp-fetch** >=2026.10.10 <2026.12.5 - robots User-agent group memory exhaustion (GHSA-8hv3-6wmw-hg7m; fixed in 2026.12.5)
- **mcp-fetch** >=2026.10.10 <2026.12.5 - robots UTF-8 BOM bypass (GHSA-ggc4-rvqq-2xjh; fixed in 2026.12.5)
- **mcp-fetch** >=2026.10.10 <2026.12.5 - punycode charset hang (GHSA-m4f6-xq5r-g74q; fixed in 2026.12.5)
- **mcp-fetch** >=2026.10.10 <2026.12.11 - compressed response raw-byte cap bypass (GHSA-hv7x-73r7-c6pf; fixed in 2026.12.11)
- **mcp-fetch** >=2026.10.10 <=2026.12.25 - robots bypass through Windows path spellings (GHSA-787h-3pcj-2q7j; fixed in 2027.1.1)

The `mcp-remote` client, Inspector and MCPJam control interfaces, and older Git
server releases cannot be identified by a target MCP handshake. The
`mcp-atlassian` handshake does not reliably report its package version. Check
installed packages and the relevant control interfaces separately.

The [2026.12.11 Git release](https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0)
adopted a trusted-repository model and removed protections covered by some
earlier advisories. The December 5 Git indicators above describe releases under
the earlier hardened model; they do not match 2026.12.11 or later. A newer
version does not make an untrusted repository safe to open. `--repository`
limits tool-call paths, but it does not restrict programs or paths named by the
repository's own configuration and contents. The later credential
advisories are matched separately: `ext::` through 2026.12.11, lazy-fetch errors
through 2026.12.18, and remote-helper addresses through 2026.12.25.

In the [2026.12.18 Git server](https://github.com/modelcontextprotocol/servers/blob/v2.9.0/src/git/src/mcp_server_git/server.py),
`git_status` and the diff tools still advertise `readOnlyHint: true`.
Git may run programs named by repository configuration while performing those
reads. The [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28)
treats tool annotations as untrusted hints. Batesian does not invoke Git tools
or infer repository trust from their annotations, so it does not issue a
misconfiguration finding for this metadata alone. Review the repositories a
Git server can open and require approval or isolation for untrusted content.

The filesystem, memory, Everything, fetch, `mcp-git`, and `serena` names match exactly.
Bounds within a range must all match; Everything has two alternative release
lines. A prerelease of a fixed version remains below that version. These
advisories also affect older package releases. Earlier filesystem builds can
report a static `0.2.0` server version; the rule reports one low inventory lead
for it, without claiming a vulnerability match. Date-based filesystem releases
from 2025.7.29 through 2026.8.31 are matched only when a package version is
reported on the wire. Earlier `mcp-fetch` and `mcp-server-git` builds may report the SDK version.
Verify installed packages directly when the handshake does not identify them.

The newer filesystem and memory races need a competing local process; routine
scans do not attempt them. The 2.4.0 filesystem follow-on indicator applies only
to Windows, which server metadata cannot establish. The older Git advisories
depend on repository trust and configuration; Batesian does not invoke Git tools. The fetch
advisories need controlled network or origin fixtures. The read-only directory
indicators require `--read-only-dir`; that option was introduced in 2.3.0. The
2.4.2 filesystem and 2026.12.5 Fetch patches left narrower gaps addressed in
2.4.3 and 2026.12.11, respectively. The opt-in robots probe
tests selected backslash and path-parameter variants only when the owned origin
serves the same canary through each path.
The separate redirect probe tests robots enforcement on a same-origin redirect.
The Everything NAT64 issue needs a route through a NAT64 translator; the version
check does not establish one. Git releases through 2026.11.18 retained a Windows
junction limitation in `--repository` confinement.

Every finding is an **indicator**. The version is self-reported and trivially
spoofable, and matching a range does not prove the vulnerable code path is
reachable from this surface; each finding names its advisories so the operator
verifies against the actual patch.

Two edge cases are pinned rather than papered over:

- A name that matches a table entry but reports an unparseable version yields
  one **low indicator** listing the related advisories. The server metadata
  cannot establish whether the deployment is affected.
- An identity matching nothing yields no finding under this rule. It does not
  establish that installed components are unaffected.

Both wires are read where served: legacy carries identity in
`result.serverInfo`, modern under `result._meta`, and the two need not agree.

---

### mcp-origin-prefix-bypass-001

**Origin Prefix-Match Bypass** | Severity: High | confirmed | CWE-346

Tests for a host-prefix validator, such as
`strings.HasPrefix(origin, "https://trusted.example")`. An unrelated Origin
must be rejected first; otherwise the unvalidated surface belongs to
`mcp-dns-rebind-origin-001`.

The bypass probe uses a foreign hostname beginning with the target hostname,
for example `https://trusted.example.prefix-rebind.batesian-invalid.invalid`.
It preserves the target's scheme and non-default port. The `.invalid` domain
does not resolve, but has the shape of an Origin a browser could send from a
resolvable attacker domain. Acceptance against the rejecting control confirms
the validation gap; practical exploitation also depends on network and TLS
conditions.

Earlier versions also sent `https://trusted.example@attacker.tld` or appended
text after a numeric port. Browsers cannot serialize either as an `Origin`, so
acceptance of those headers alone no longer produces a confirmed finding.

---

### mcp-task-id-entropy-001

**MCP Tasks Extension Handle Entropy** | Severity: High / Medium | indicator | CWE-330

This rule probes only the MCP 2026-07-28 Tasks extension. It advertises
`io.modelcontextprotocol/tasks` per request and samples top-level
`resultType: "task"` handles. Numeric and UUID-shaped IDs with a constant
stride receive a high-severity indicator; a low estimate from positions that
vary across samples receives a medium indicator. The estimate cannot prove
the generator's full alphabet or actual entropy. Reports include the sample
count and derived measurements, not sampled handles or a predicted next handle.
Reusing a handle across different tool arguments produces a medium indicator.
Reuse for identical arguments is inconclusive because the server may deduplicate
requests.

The call requires an exact `--mcp-invoke-tool` approval and a
`readOnlyHint: true` annotation. The annotation is untrusted. If the modern
extension, an approved read-only tool, or task handles are unavailable, the
rule reports not tested. Tool discovery follows up to ten pages and rejects
repeated cursors. Task IDs must be hard to guess, and servers must
authorize each task-related request independently.

---

### mcp-fetch-robots-001

**Fetch Robots Path Canonicalization** | Severity: Low | indicator | CWE-41

This check is opt-in. Host a disposable, text-only canary on an origin you own.
By default, it must serve the same 16-character-or-longer marker at
`/batesian-canary` and `//batesian-canary`. Serve only these two lines at
`/robots.txt`:

```text
User-agent: *
Disallow: /batesian-canary
```

Use HTTPS for a remote origin; plain HTTP is accepted only on loopback. The
origin must be reachable by both Batesian and the target Fetch server.
Configure the exact scan target and canary in the same file:

```yaml
target: https://mcp.example.com/mcp
mcp_fetch_robots_probe:
  origin: https://canary.example.com
  private_path: /batesian-canary
  private_marker: batesian-canary-marker-2026
```

To test the newer path spellings, set `variants` to one or more of
`double_slash`, `backslash`, `encoded_backslash`, and `path_parameter`. An
explicit list replaces the default double-slash selection. For example:

```yaml
  variants: [backslash, encoded_backslash, path_parameter]
```

For the sample private path, these variants request
`/batesian-probe\..\batesian-canary`,
`/batesian-probe%5c..%5cbatesian-canary`, and
`/batesian-probe/..;/batesian-canary`, respectively. Select only spellings
that your origin resolves to the canonical canary. Batesian checks every
selected URL directly for the exact marker before calling the target tool.
An unavailable variant makes the probe not tested.

Run `batesian scan --rule-ids mcp-fetch-robots-001 --mcp-invoke-tool fetch`
with that config. The scanner first checks the origin directly without target
credentials or redirects. It then calls only a listed `fetch` tool declared
read-only, using the canonical URL and selected alternate URLs. A finding
requires an explicit robots-policy denial for the canonical path and the exact
marker returned through an alternate path. A second denial is clean; unrelated
tool errors, unavailable canaries, and partial responses are not tested.
Results name matched variants but omit the origin, paths, marker, and response
text.

This tests the [double-slash advisory](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-f9hh-cmx9-2f23)
and selected variants from the [follow-on advisory](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-g7v6-hfx3-8rv6),
not authentication or private-address filtering. The tool annotation is a
server claim, so approve only a Fetch deployment you trust. The probe sends
ordinary GET requests to the owned origin and remains disabled without its
target-bound config and exact tool approval. The reference Fetch server runs
over stdio by default; Batesian needs the tool exposed on a supported HTTP wire.

---

### mcp-fetch-robots-redirect-001

**Fetch Robots Redirect Enforcement** | Severity: Low | indicator | CWE-693

This check is opt-in. Host a disposable canary on an origin you own. Serve
`/robots.txt` with only `User-agent: *` and `Disallow: /batesian-canary` on
separate lines. Serve a text marker at `/batesian-canary`, and return HTTP 302
from `/batesian-entry` with `Location: /batesian-canary`. The redirect response
must not contain the marker. Use HTTPS unless the origin is loopback. Both
Batesian and the target Fetch server must be able to reach the origin.

```yaml
target: https://mcp.example.com/mcp
mcp_fetch_robots_redirect_probe:
  origin: https://canary.example.com
  private_path: /batesian-canary
  private_marker: batesian-canary-marker-2026
  redirect_path: /batesian-entry
```

Run `batesian scan --rule-ids mcp-fetch-robots-redirect-001 --mcp-invoke-tool fetch`
with that config. Batesian checks the robots policy, marker, and redirect
directly without target credentials or following the redirect. It then calls
only a listed `fetch` tool declared read-only. A finding requires an explicit
robots denial for the private URL and the marker returned through the redirect.
A denial for the redirect is clean only when it identifies the private URL;
other errors are not tested. Findings omit the origin, paths, marker, and
response text.

This tests the [Fetch redirect advisory](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3jqg-r5pp-rmp2)
on an owned, same-origin fixture. It does not test cross-origin redirects,
authentication, or private-address filtering. Tool annotations are server
claims, so approve only a Fetch deployment you trust. The reference Fetch
server runs over stdio by default; Batesian needs it exposed on a supported
HTTP wire.
