# testdata

This directory contains vulnerable fixtures, SDK compatibility targets, and a Go
mock server helper used to validate Batesian against live HTTP endpoints.

**Do not deploy these servers in production or on a public network.** Some are
intentionally misconfigured to be exploitable.

The fixtures bind to `127.0.0.1`. The OAuth metadata SSRF fixture also blocks
registrant-supplied URL fetches unless started with `--allow-metadata-fetch`.

---

## Prerequisites

```sh
pip install starlette uvicorn httpx "mcp>=2,<3"
```

The official A2A SDK target has a separate dependency:

```sh
pip install "a2a-sdk[http-server]>=1,<2" uvicorn
```

The Go SDK JSON key matrix needs Go, Python 3, and curl. Run
`sh testdata/mcp_go_sdk_key_alias/check.sh` from the repository root. It builds
three pinned SDK releases in a temporary module and removes the servers after
each scan.

Two fixtures use the MCP Python SDK, `mcp_unauth_resources_server.py` and
`mcp_modern_era_server.py`; the rest are plain Starlette. Both import
`mcp.server.mcpserver.MCPServer`, so both need the v2 line: it renamed `FastMCP`
to `MCPServer` with no compatibility alias and neither fixture runs on 1.x. The
version is bounded to the v2 major above so a future major bump is a
deliberate change here instead of a fixture that stops starting.

If either fails to start with `ModuleNotFoundError: No module named
'mcp.server.mcpserver'`, the installed `mcp` is 1.x. Check with
`python -c "import importlib.metadata as m; print(m.version('mcp'))"`. This is
worth knowing before a sweep: a fixture that does not bind measures nothing, and
a run that treats it as a clean result is reporting coverage it does not have.

---

## Server Registry

The bundled rule set is **26 A2A + 44 MCP = 70 rules**. Every rule has an
in-process Go HTTP test server with vulnerable and control postures. The
servers below provide standalone live validation for selected rules; some fixtures
also run in CI. `mcp-task-access-001`, `mcp-cache-scope-001`,
`mcp-extension-consistency-001`, `mcp-mrtr-state-001`,
`mcp-subscription-scope-001`, `mcp-events-poll-scope-001`,
`mcp-response-crossover-001`, `mcp-resource-cursor-replay-001`,
`mcp-filesystem-suffix-001`, `mcp-filesystem-symlink-001`, and
`mcp-session-principal-001` have Go vulnerable fixtures only.

| File | Port | Rules covered |
|---|---|---|
| `a2a_vulnerable_server.py` | 9998 | `a2a-extcard-unauth-001`, `a2a-push-ssrf-001`, `a2a-session-smuggle-001`, `a2a-peer-impersonation-001`; `a2a-task-idor-001` and `a2a-jws-algconf-001` are silent here by design (see note below) |
| `a2a_new_rules_server.py` | 3101 | `a2a-wellknown-hostinject-001`, `a2a-artifact-tamper-001` |
| `a2a_multitenant_server.py` | 3102 | `a2a-multitenant-isolation-001` (two tenants; needs two `--principal`s) |
| `a2a_delegation_server.py` | 3103 | `a2a-delegation-integrity-001` (two principals; needs two `--principal`s) |
| `a2a_context_fixation_server.py` | 3104 | `a2a-context-fixation-001` (two principals; needs two `--principal`s) |
| `a2a_card_trust_server.py` | 3105 | `a2a-card-trust-001` |
| `a2a_extension_downgrade_server.py` | 3106 | `a2a-extension-downgrade-001` |
| `a2a_push_binding_server.py` | 3107 | `a2a-push-binding-001`, `a2a-push-lifecycle-001`, `a2a-subscription-scope-001` (two principals; vulnerable and bound postures; optional HTTP+JSON subscription mode) |
| `a2a_batch_bypass_server.py` | 3108 | `a2a-jsonrpc-batch-bypass-001` |
| `a2a_task_cancel_server.py` | 3109 | `a2a-task-cancel-idor-001` (two principals; needs two `--principal`s) |
| `a2a_card_security_unenforced_server.py` | 3110 | `a2a-card-security-unenforced-001` |
| `a2a_secured_agent.py` | 3111 | authorization control: no findings on `secured`; five ownership findings on `idor`; task enumeration on page two under `idor-paged`; anonymous task read on `unauth-read` (needs `--token tok-a` and two principals) |
| `a2a_sdk_agent.py` | 3120 | Official Python SDK compatibility: card discovery, JSON-RPC and HTTP+JSON task exchanges, and `a2a-session-smuggle-001` on JSON-RPC against the current 1.x SDK |
| `mcp_unauth_resources_server.py` | 7787 | `mcp-resources-unauth-001` |
| `mcp_oauth_dcr_server.py` | 7788 | `mcp-oauth-dcr-001` (two postures, see below; tracks registrations at `/__clients`) |
| `mcp_oauth_audience_server.py` | 7785 | `mcp-oauth-audience-002` (four sub-paths, one per bug class; target each, not the root) |
| `mcp_new_rules_server.py` | 3100 | `mcp-prompt-unauth-001`, `mcp-tools-unauth-001`; `mcp-init-downgrade-001` needs the `downgrade` posture, see below |
| `mcp_session_fixation_server.py` | 7786 | `mcp-session-fixation-001` |
| `mcp_header_body_split_server.py` | 7789 | `mcp-header-body-split-001` (modern wire, medium indicator) |
| `mcp_go_sdk_key_alias/server.go` | 7821 | Official Go SDK v1.3.0, v1.4.0, and v1.4.1 matrix for `mcp-json-key-alias-001`; `check.sh` runs the CLI and asserts no tool calls |
| `mcp_sse_resume_replay_server.py` | 7790 | `mcp-sse-resume-replay-001` |
| `mcp_oauth_metadata_ssrf_server.py` | 7791 | `mcp-oauth-metadata-ssrf-001` |
| `mcp_secret_canary_server.py` | 7792 | `mcp-secret-canary-001` |
| `mcp_confused_deputy_server.py` | 7793 | `mcp-confused-deputy-001` |
| `mcp_dns_rebind_origin_server.py` | 7794 | `mcp-dns-rebind-origin-001` (two postures, see below) |
| `mcp_batch_bypass_server.py` | 7795 | `mcp-jsonrpc-batch-bypass-001` |
| `mcp_completion_unauth_server.py` | 7796 | `mcp-completion-unauth-001` |
| `mcp_logging_unauth_server.py` | 7797 | `mcp-logging-unauth-001` |
| `mcp_task_idor_server.py` | 7798 | `mcp-task-idor-001` (two principals and `--mcp-invoke-tool research`; two postures) |
| `mcp_modern_era_server.py` | 7799 | none, by design: an era-detection target, see below |
| `mcp_era_downgrade_server.py` | 7800 | `mcp-era-downgrade-001` (two postures, see below) |
| `mcp_large_body_server.py` | 7801 | the unauth family at responses past the body read limit, see below |
| `mcp_transient_failure_server.py` | 7802 | the unauth family when a probe fails without refusing, see below |
| `mcp_session_as_credential_server.py` | 7803 | `mcp-session-as-credential-001` (needs `--token tok-a`; four postures, see below) |
| `mcp_log_optin_server.py` | 7804 | `mcp-log-optin-001` must fire on `always`; stay silent on `on-optin`; report not tested on `never` (three postures, see below) |
| `mcp_tool_param_traversal_server.py` | 7805 | `mcp-tool-param-traversal-001` fires on `vulnerable` with `--mcp-invoke-tool read_note`; silent on `patched` |
| `mcp_scope_confusion_server.py` | 7806 | `mcp-scope-confusion-001` must fire on `vulnerable`; stay silent on `patched` and `open`, on both legacy and `modern-` postures (needs two principals and `--mcp-scope-tool delete_item`) |
| `mcp_shadow_surface_server.py` | 7807 + 6277 | `mcp-shadow-surface-001`: high indicator on `shadow-open`, medium indicator on `shadow-hardened`, low indicator on `shadow-protected`, silent on `none` |
| `mcp_tool_poisoning_server.py` | 7808 | `mcp-tool-poisoning-001`: checks 1-3 fire on `poisoned`, check 4 fires on `drifting`, all silent on `clean` (three postures, see below) |
| `mcp_vulnerable_version_server.py` | 7809 | `mcp-vulnerable-version-001` fires on `vulnerable`, `intermediate`, `recent`, and `prior_fix`; stays silent on `patched` and `unknown` (six postures, see below) |
| `mcp_origin_prefix_bypass_server.py` | 7811 | `mcp-origin-prefix-bypass-001` fires on `prefix`; stays silent on `port-prefix`, `hardened`, and `open` |
| `mcp_task_entropy_server.py` | 7812 | Modern Tasks extension; `mcp-task-id-entropy-001` flags `weak` with `--mcp-invoke-tool wait_a_moment`, silent on `clean` |
| `mcp_token_replay_server.py` | 7813 | `mcp-token-replay-001` must fire on `vulnerable`; stay silent on `patched` (two postures, see below) |
| `mcp_param_header_server.py` | 7814 | `mcp-param-header-mismatch-001` flags `vulnerable` with `--mcp-invoke-tool lookup`; silent on `patched` |
| `a2a_push_callback_auth_server.py` | 7810 | `a2a-push-callback-auth-001` must fire on `unsigned`; stay silent on `signed`; report not tested on `nocallback` (three postures, see below) |

**Coverage.** The 50 standalone fixture mappings above have been exercised
against live servers. `mcp-task-access-001` is validated by the Go test server
in `internal/attack/mcp/task_access_test.go` and is not part of the standalone
Python fixture suite. `mockserver.go` is a Go helper used by unit tests via
`net/http/httptest`; it is not a standalone server.

A registry row is a claim, and claims rot. Three things make a fixture look broken
when it is not, so check them before concluding a rule has regressed:

- **Tokens.** The multi-principal fixtures expect `tok-a` and `tok-b`
  specifically, not arbitrary names.
- **Target.** The OAuth fixtures (`mcp_oauth_dcr_server.py`,
  `mcp_oauth_metadata_ssrf_server.py`, `mcp_confused_deputy_server.py`) are
  scanned at the root, not at `/mcp`. `mcp_oauth_audience_server.py` is the
  opposite: each bug class lives at its own sub-path, so the target must name the
  endpoint (`http://127.0.0.1:7785/vulnerable-substring/mcp` and so on). Scanning
  its root correctly reports "not tested".
- **Audience case.** `mcp_oauth_audience_server.py` advertises
  `https://API.example.com/mcp`, mixed case on purpose so the case-fold endpoint
  has something to vary. Either omit `--audience-claim` and let RFC 9728 discovery
  supply it, or pass that exact value. Passing an all-lowercase spelling used to
  silently disable the substring and case-fold probes, because every probe is built
  from the value given and RFC 7519 compares the claim exactly; the rule now
  reports "not tested" and names both values instead.
- **Postures.** Several fixtures need a non-default argument, listed above.

**`mcp_modern_era_server.py` is the one server here that is not deliberately
vulnerable.** It is built on the official MCP Python SDK and speaks the
2026-07-28 revision, so era detection (`internal/attack/mcp/era.go`) can be
checked against a real modern server instead of against the specification alone.
It is not, however, a silent target: the SDK applies no authorization, so the
unauth rules fire against it on both wires and report roughly ten findings. What
this fixture proves is that the era is detected and driven correctly, not that a
scan comes back clean. `.github/workflows/mcp-era-watch.yml` starts it on PRs
and weekly runs, then executes the integration-tagged tests in
`internal/attack/mcp/era_live_test.go` against it:

```sh
python testdata/mcp_modern_era_server.py &
BATESIAN_LIVE_MCP_ENDPOINT=http://127.0.0.1:7799/mcp \
  go test -tags=integration -run TestDetectEra_Live ./internal/attack/mcp/
```

Because the SDK serves both eras from one server, it also answers the 2025-era
`initialize` handshake, which is why the existing rules still work against
current deployments.

**`mcp_large_body_server.py` is a size test, not a new vulnerability.** It has no
authentication at all, so it should produce the same findings any open server
does. What it varies is response size: every listing and read is padded past the
scanner's body read limit, which is what a real server does without trying once it
has a few hundred tools or a config file worth reading.

```sh
python testdata/mcp_large_body_server.py            # ~1.33 MB responses
python testdata/mcp_large_body_server.py 7801 8     # ~20 KB, the control
```

Both invocations must produce the same findings. They did not: the read limit was
1 MB and truncated silently, the truncated JSON-RPC result was unparseable, and
rules that treat an unparseable probe the same as a refused one reported those
surfaces clean. The large server gave 1 finding where the small one gave 7, so a
server could hide every unauthenticated-access finding by being large. If the two
invocations ever disagree again, a body is being truncated somewhere.

**`mcp_task_idor_server.py` takes a posture argument**, defaulting to `vulnerable`:

```sh
python testdata/mcp_task_idor_server.py              # creation and reads authenticated
python testdata/mcp_task_idor_server.py create-open  # only reads authenticated
```

Approve the fixture tool with `--mcp-invoke-tool research` when scanning. Both
postures must produce the same three findings. The rule suppresses itself when
a server authenticates nothing, because anonymous task access is not an IDOR,
but it used to decide that from task creation alone. The
`create-open` posture leaves a task-augmented `tools/call` open while `tasks/get`,
`tasks/result` and `tasks/list` all require a Bearer token and none of them are
scoped to the creator. That is a real authorization boundary on the exact surface
the rule tests, and the scanner reported the server clean. Run both postures when
touching the discriminator: agreement is the property under test.

**`mcp_new_rules_server.py` takes a posture argument**, defaulting to `open`:

```sh
python testdata/mcp_new_rules_server.py            # prompt-unauth + tools-unauth
python testdata/mcp_new_rules_server.py downgrade  # mcp-init-downgrade-001
```

`mcp-init-downgrade-001` needs its own posture because accepting an old protocol
version is not the bug. Version negotiation permits a server to honour a supported
older revision, so the rule requires an asymmetry: resources/list REJECTED under
the modern version but GRANTED under the pre-auth 2024-11-05. The `open` posture
enforces nothing and therefore grants both, which is
`mcp-resources-unauth-001`'s finding rather than a downgrade, and the rule
correctly stays silent.

This row claimed `mcp-init-downgrade-001` for a long time while the rule could not
possibly fire against the fixture, so a critical-severity rule had no standalone
fixture at all and nobody could tell from the table. That is the failure the note
below about confirming a rule actually fires is warning about.

**`mcp_transient_failure_server.py` separates a failure from a refusal.** It has
no authentication, and selects how its listing methods answer:

```sh
python testdata/mcp_transient_failure_server.py 7802 ok    # findings
python testdata/mcp_transient_failure_server.py 7802 401   # clean, auth enforced
python testdata/mcp_transient_failure_server.py 7802 502   # not tested
```

All three must differ. They did not: the rules gated on
`if err != nil || !resp.IsSuccess() { return nil }`, so a gateway 502 was
indistinguishable from a 401 and both reported the surfaces clean. An operator
could not tell "this server enforces auth" from "the scanner could not tell". If
the 401 and 502 runs ever agree again, that conflation is back.

The same conflation lived in four rules that compare two probes or gate a finding on
a control, and `mcp-init-downgrade-001` is now covered by this fixture too: on the
`502` posture it reports not tested, naming the version whose listing returned no
verdict, where it used to read the gateway error as "authorization enforced under the
modern version" and emit a critical downgrade bypass.

**`mcp_era_downgrade_server.py` takes a posture argument**, defaulting to
`vulnerable`:

```sh
python testdata/mcp_era_downgrade_server.py vulnerable      # rule must fire
python testdata/mcp_era_downgrade_server.py discovery-only  # rule must stay silent
```

`discovery-only` serves one wire and gates nothing, while still answering
`server/discover` (which every server implements whatever era it serves) with a
`supportedVersions` list that names only handshake-era revisions. It is the
posture a server built on the Go SDK has when `StreamableHTTPOptions.Stateless`
is left false. It exists because era detection used to read "discovery answered"
as "the modern wire is served", which turned that server's `400 Bad Request:
protocol version "2026-07-28" is only supported on stateless HTTP servers` into
the refused half of an authorization asymmetry and produced a critical
`mcp-era-downgrade-001` finding against a target with no authorization at all.

**`mcp_oauth_dcr_server.py` takes a posture argument**, defaulting to `managed`, and
the two differ only in whether the server implements RFC 7592 client management:

```sh
python testdata/mcp_oauth_dcr_server.py managed    # the scan must leave 0 clients behind
python testdata/mcp_oauth_dcr_server.py unmanaged  # the scan cannot clean up, and must say so
```

Testing what dynamic client registration accepts means asking it to accept something,
so three rules necessarily create a client here: `mcp-oauth-dcr-001`,
`mcp-confused-deputy-001` and `mcp-oauth-metadata-ssrf-001`. `GET /__clients` reports
what is still registered, which is a validation helper and no part of any OAuth spec.
Measured across the two postures: `managed` ends with `{"count":0}`, `unmanaged` ends
with three `batesian-*` clients and three findings that say so in their evidence.

**`a2a_secured_agent.py` is the authorization negative control.** Its `secured`
posture binds tasks to their owners; `idor` relaxes that boundary. The delegation
fixture also requires authentication, but intentionally permits cross-principal
continuations. The positive fixtures store follow-up messages so the delegation
rule can verify them through owner-side task history.

```sh
python testdata/a2a_secured_agent.py secured      # NO rule may fire: any finding is a false positive
python testdata/a2a_secured_agent.py idor         # the five ownership rules must all fire
python testdata/a2a_secured_agent.py unauth-read  # a2a-task-idor-001 must fire, and only it
```

`unauth-read` exists because **no fixture made `a2a-task-idor-001` fire at all**. That
rule needs creation to be auth-gated, so the finding is broken authorization rather
than absent authentication, AND the read to answer an anonymous caller. No fixture
offered that shape, so the rule's disclosure path had zero coverage on a live socket
and only its Go harness exercised it. In this posture `GetTask`/`tasks/get` are exempt
from the credential check and hand back the owner's task; everything else still
enforces.

Ownership enforcement is the only difference between the two postures, which is what
makes a diff between them mean something. Both require a bearer token, so run it with
`--token tok-a` and two principals; without them the rules report not tested, and say
so. `a2a-peer-impersonation-001` reports not tested against both, because the fixture
publishes no trusted issuer.

Its v1.0 response envelopes follow captured `a2a-sdk` shapes: `SendMessage` nests
the Task under `result.task`, while `GetTask` returns it flat. The IDOR posture
intentionally stores allowed continuations for owner readback; an unchanged-task
SDK reply is covered separately as an inconclusive Go test. The equivalent live
check runs in CI, alongside the in-process Go posture matrix.

**`mcp_session_as_credential_server.py` takes a posture argument**, defaulting to
`vulnerable`, and needs `--token tok-a`:

```sh
python testdata/mcp_session_as_credential_server.py vulnerable             # rule must fire
python testdata/mcp_session_as_credential_server.py open-handshake         # rule must fire
python testdata/mcp_session_as_credential_server.py patched                # rule must stay silent
python testdata/mcp_session_as_credential_server.py session-presence-auth  # rule must stay silent
```

All four are stateful and reject a session id they never issued, which is what
lets the rule attribute a success to the issued id. `open-handshake` is the same
bug as `vulnerable` on a server that gates nothing at `initialize`: the session
remembers who opened it, and that memory authorizes later calls that carry no
credential. It exists because an open handshake is not the same thing as no
authorization, and a rule that treats it as such reports nothing here.
`patched` authenticates every request on its own credential.
`session-presence-auth` authenticates nothing but
demands a session id on every non-initialize request, so a stripped request is
refused for session reasons rather than credential ones; it is the shape of the
official MCP C# SDK's stateful sample, which this rule reported as vulnerable
until the anonymous-handshake control was added. Without `--token` the rule
reports inconclusive against all three, since it cannot ask whether a session id
substitutes for a credential it was never given.

**`mcp_dns_rebind_origin_server.py` takes a posture argument**, defaulting to
`vulnerable`:

```sh
python testdata/mcp_dns_rebind_origin_server.py vulnerable  # one finding, handshake wire
python testdata/mcp_dns_rebind_origin_server.py wire-split  # one finding, and it must name the 2026-07-28 wire
```

`wire-split` serves both wires and validates Origin on the handshake wire only. The
rule used to send only `initialize`, so it could see neither half of this: a
2026-07-28 server has no `initialize` at all, and a server that has fixed one wire
reads as clean if only the fixed one is probed. Origin checking is normally
middleware, and the two wires can sit behind different handlers.

**`mcp_log_optin_server.py` takes a posture argument**, defaulting to `always`, and
speaks the 2026-07-28 wire only:

```sh
python testdata/mcp_log_optin_server.py always    # rule must fire
python testdata/mcp_log_optin_server.py on-optin  # rule must stay silent
python testdata/mcp_log_optin_server.py never     # rule must report NOT TESTED
```

The third posture is the one worth having. Emitting log notifications is a MAY, so a
server that never emits any is indistinguishable from one that gates them correctly,
and reporting it clean would be a pass with no evidence behind it. That is why the
rule sends a control request asking for logs before it sends the probe that does not.
While the rule was being written that control was briefly dead logic: silent-control
and silent-probe both fell through to clean, so removing the control changed no
output at all. `never` is what pins the difference, and `on-optin` is what keeps the
clean verdict a real one, since the control proves the server logs on this surface
and it withheld the frames when they were not asked for.

The multi-tenant and delegation fixtures exercise the chained rules: they require
two principals supplied with `--principal name=...,token=...,tenant=...` (or a
`principals:` block in `batesian.yaml`). When both `a2a-multitenant-isolation-001`
and `a2a-delegation-integrity-001` run in the same scan, the delegation rule
(a consumer) reuses a task-id the multi-tenant rule (a producer) published to the
blackboard.

**`mcp_tool_param_traversal_server.py` takes a posture argument**, defaulting to
`vulnerable`:

```sh
python testdata/mcp_tool_param_traversal_server.py vulnerable  # rule must fire
python testdata/mcp_tool_param_traversal_server.py patched     # rule must stay silent
batesian scan --target http://127.0.0.1:7805 --rule-ids mcp-tool-param-traversal-001 --mcp-invoke-tool read_note
```

Both postures serve two tools: `read_note`, annotated `readOnlyHint: true` with a
`path` parameter, and `admin_read`, carrying the same bug with **no annotations**.
The scanner dispatches only approved, annotated tools, so `admin_read` staying broken and
untouched is part of the validation: if a finding ever names it, the safety gate
is gone. The oracle reads resolution disclosures, not file content - every probe
names a file that does not exist, in either posture. The patched baseline still
discloses its in-root lookup; traversal attempts receive a generic refusal. This
lets the rule complete instead of skipping for lack of a baseline.

**`mcp_scope_confusion_server.py` takes a posture argument**, defaulting to
`vulnerable`, and needs `--token tok-a` plus two principals:

```sh
python testdata/mcp_scope_confusion_server.py vulnerable  # rule must fire
python testdata/mcp_scope_confusion_server.py patched     # rule must stay silent
python testdata/mcp_scope_confusion_server.py open        # rule must stay silent
python testdata/mcp_scope_confusion_server.py modern-vulnerable  # rule must fire
python testdata/mcp_scope_confusion_server.py modern-patched     # rule must stay silent
python testdata/mcp_scope_confusion_server.py modern-open        # rule must stay silent
```

```sh
batesian scan --target http://127.0.0.1:7806 --token tok-a \
  --principal name=full,token=tok-a --principal name=limited,token=tok-b \
  --mcp-scope-tool delete_item -v
```

All postures authenticate every non-initialize method; `tok-a` is the full
principal and `tok-b` the limited one. In `vulnerable` both reach everything,
so `delete_item` dispatches for either while an anonymous call is refused -
the confirmed failure. In `patched` the limited token draws
`insufficient_scope` before argument validation and the boundary held. In
`open` nothing authenticates at all, the anonymous control dispatches, and the
rule suppresses itself because identity gates nothing here. The fixture has no
stored items, so its approved
`delete_item` probes cannot remove data.

**`mcp_shadow_surface_server.py` binds two ports** and takes a posture argument,
defaulting to `shadow-open`:

```sh
python testdata/mcp_shadow_surface_server.py shadow-open       # high indicator
python testdata/mcp_shadow_surface_server.py shadow-hardened   # medium indicator
python testdata/mcp_shadow_surface_server.py shadow-protected  # low indicator
python testdata/mcp_shadow_surface_server.py none              # silent
batesian scan --target http://127.0.0.1:7807 --rule-ids mcp-shadow-surface-001 -v
```

Port 7807 is the named target and serves nothing but 404s. Port 6277 is the
shadow listener - an inspector-style page plus a read-only tool listing -
which exists to prove the rule finds surfaces the operator never aimed at. In
`shadow-hardened` the listener refuses any request carrying a foreign Origin,
so only the medium severity may appear. In `shadow-protected`, initialization
is anonymous but the listing requires authentication, so only the dashboard
indicator appears. In `none` the second listener simply
is not started; a closed port is an answer, and the rule reporting clean there
is checked-and-absent rather than could-not-tell.

> Note: some multi-rule Python servers may still carry leftover routes from rules
> that were pruned from the scanner. Only the rule IDs listed in the table above
> are part of the current rule set.

**A rule staying silent against its fixture is not always a fixture bug.** Two
rules on `a2a_vulnerable_server.py` are silent by design, because the fixture
does not exhibit what they test for:

- `a2a-task-idor-001` requires authentication to be enforced on task creation, so
  that reading a task back without credentials demonstrates broken *authorization*
  rather than absent *authentication*. This fixture enforces no authentication at
  all, so the rule's discriminator correctly suppresses the finding. That
  no-auth exposure is `a2a-peer-impersonation-001`'s territory, and it does fire.
- `a2a-jws-algconf-001` analyses JWS signatures on the agent card. This fixture
  deliberately serves an unsigned card, so there is nothing to analyse.

**`a2a-peer-impersonation-001` reports "not tested" against most fixtures here, and
that is correct.** The rule forges a JWT and asks whether the server accepts it. To
mean anything, the forged token has to carry the issuer the target actually trusts:
a server that checks the issuer against an allowlist before verifying the signature
refuses an unknown issuer with a 401, which looks exactly like a server that
verified the signature and rejected it. The rule therefore discovers the issuer from
RFC 9728 protected-resource metadata or from an `openIdConnect` / `oauth2`
securityScheme in the agent card. Six of the eleven A2A fixtures publish neither and
refuse the forged token, so the rule cannot attribute the refusal and says so
instead of reporting clean. Only `a2a_card_security_unenforced_server.py` publishes
security schemes; the four fixtures where the rule fires do so because they accept
the token, which needs no issuer at all.

When adding a fixture, confirm the rule actually fires against it rather than
assuming coverage from the registry table. `a2a-session-smuggle-001` was listed
here for a long time while the fixture returned a hardcoded task history that
could never contain the scanner's marker, so the rule could never confirm the
injection and always reported nothing.

---

## Running a validation

```sh
# Start the server (in one terminal)
python testdata/a2a_vulnerable_server.py

# Run rules against it (in another terminal)
batesian scan --target http://127.0.0.1:9998 --timeout 15 -v
```

For a specific rule only:

```sh
batesian scan --target http://127.0.0.1:9998 --rule-ids a2a-push-ssrf-001 -v
```



**`mcp_tool_poisoning_server.py` takes a posture argument**, defaulting to
`poisoned`:

```sh
python testdata/mcp_tool_poisoning_server.py poisoned   # checks 1, 2, 3 fire
python testdata/mcp_tool_poisoning_server.py drifting   # check 4 fires
python testdata/mcp_tool_poisoning_server.py clean      # all silent
batesian scan --target http://127.0.0.1:7808 --rule-ids mcp-tool-poisoning-001 -v
```

The `poisoned` posture carries a zero-width payload, an instruction-override
phrase, and a duplicate `github_create_issue` pair in one stable manifest -
three findings, no drift. `drifting` alternates two benign manifests on
consecutive reads, so only the drift check may fire; its evidence names what
was added or changed. `clean` is factual, unique and stable. Nothing beyond
`tools/list` is served anywhere, so validation never executes a tool.

**`mcp_vulnerable_version_server.py` takes a posture argument**, defaulting to
`vulnerable`:

```sh
python testdata/mcp_vulnerable_version_server.py vulnerable  # medium indicator
python testdata/mcp_vulnerable_version_server.py intermediate  # medium indicator
python testdata/mcp_vulnerable_version_server.py recent        # medium indicator
python testdata/mcp_vulnerable_version_server.py prior_fix     # low indicator
python testdata/mcp_vulnerable_version_server.py patched     # silent
python testdata/mcp_vulnerable_version_server.py unknown     # silent
batesian scan --target http://127.0.0.1:7809 --rule-ids mcp-vulnerable-version-001 -v
```

The six postures differ only in `serverInfo`: four affected `mcp-git` versions,
the fixed 2027.1.1 release, and an unrelated identity. The patched and
unknown postures pin the upper range boundary and exact identity match. Only
`initialize` is served; the rule reads identity and nothing else.

**`a2a_push_callback_auth_server.py` takes a posture argument**, defaulting to
`unsigned`. batesian starts its local OOB listener for this one, so no extra
flags are needed:

```sh
python testdata/a2a_push_callback_auth_server.py unsigned    # high finding
python testdata/a2a_push_callback_auth_server.py signed      # silent
python testdata/a2a_push_callback_auth_server.py nocallback  # NOT TESTED
batesian scan --target http://127.0.0.1:7810 --rule-ids a2a-push-callback-auth-001 -v
```

All three postures register the caller's config verbatim on the v1.0 wire.
`unsigned` drops the token on the outbound call, so the notification carries
nothing a receiver could authenticate. `signed` presents it in the documented
header and must stay silent. `nocallback` never dials out at all; the rule
reports not tested because its oracle never ran, which is different from a
clean claim about callbacks nobody sent.


**`mcp_origin_prefix_bypass_server.py` takes a posture argument**, defaulting to
`prefix`:

```sh
python testdata/mcp_origin_prefix_bypass_server.py prefix    # high finding
python testdata/mcp_origin_prefix_bypass_server.py port-prefix # silent
python testdata/mcp_origin_prefix_bypass_server.py hardened  # silent
python testdata/mcp_origin_prefix_bypass_server.py open      # silent
batesian scan --target http://127.0.0.1:7811 --rule-ids mcp-origin-prefix-bypass-001 -v
```

The `prefix` posture matches only the target's scheme and hostname, so a
browser-shaped attacker hostname passes. `port-prefix` matches the complete
host:port string: it accepts malformed userinfo headers, but rejects the
foreign-hostname probe. `hardened` parses and compares the full origin;
`open` accepts the unrelated control and is covered by the sibling rule.

**`mcp_task_entropy_server.py` takes a posture argument**, defaulting to
`weak`:

```sh
python testdata/mcp_task_entropy_server.py weak   # high sequential finding
python testdata/mcp_task_entropy_server.py clean  # silent
batesian scan --target http://127.0.0.1:7812 --rule-ids mcp-task-id-entropy-001 --mcp-invoke-tool wait_a_moment -v
```

The `weak` posture mints handles from a plain counter with a visible stride,
contrary to the extension's unguessability requirement. Task requests still
require authorization. `clean` mints uuid-shaped handles.
The only tool served is annotated read-only and never acts on its arguments,
so validation mints handles and executes nothing.

**`mcp_token_replay_server.py` takes a posture argument**, defaulting to
`vulnerable`:

```sh
python testdata/mcp_token_replay_server.py vulnerable  # 3 findings (high x2, critical)
python testdata/mcp_token_replay_server.py patched     # silent
batesian scan --target http://127.0.0.1:7813 --rule-ids mcp-token-replay-001 -v
```

Both postures publish RFC 9728 metadata and refuse an unauthenticated
initialize, which is what lets the rule judge its forged probes at the gate.
In `vulnerable`, ANY well-formed bearer is accepted, so the no-aud and
wrong-aud forgeries land high and the alg:none forgery lands critical. In
`patched`, tokens are checked against the single credential this fixture
issued - an exact presentation match that a random-keyed signature fails for
the same reason real signature verification fails it - so every forged probe
is rejected and the rule stays silent. The fixture implements no tool surface:
the probe is purely about token handling.

**`mcp_param_header_server.py` takes a posture argument**, defaulting to
`vulnerable`:

```sh
python testdata/mcp_param_header_server.py vulnerable  # medium indicator
python testdata/mcp_param_header_server.py patched     # silent
batesian scan --target http://127.0.0.1:7814 --rule-ids mcp-param-header-mismatch-001 --mcp-invoke-tool lookup -v
```

The fixture invokes only `lookup`, an annotated read-only tool that returns an
empty result. The vulnerable posture accepts a changed parameter header while
the body stays fixed; the patched posture returns HTTP 400 and JSON-RPC -32020.

---

## Port allocation

When adding a new test server, pick the next free port, document it in the
Server Registry table above before merging. Prefer the `77xx` band for servers
in this directory that bind with uvicorn (Starlette or the MCP SDK). The `31xx`
band is used for selected multi-rule MCP/A2A servers; `9998` is reserved for
the main A2A lab server. Do not reuse a port already listed in the registry.

---

## What not to commit from this directory

The `.gitignore` excludes:
- `*.sarif` -- scan output artifacts
- `*.json` -- JSON scan results
- `*.log` -- server log files generated at runtime

Only Python source files and `mockserver.go` belong in version control.
