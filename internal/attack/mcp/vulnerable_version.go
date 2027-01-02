package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/calbebop/batesian/internal/attack"
)

// VulnerableVersionExecutor compares self-reported server versions with a
// closed advisory table. Matches are indicators, not proof of exploitability.
type VulnerableVersionExecutor struct {
	rule attack.RuleContext
}

func init() {
	attack.Register("mcp-vulnerable-version", func(rc attack.RuleContext) attack.Executor { return NewVulnerableVersionExecutor(rc) })
}

func NewVulnerableVersionExecutor(r attack.RuleContext) *VulnerableVersionExecutor {
	return &VulnerableVersionExecutor{rule: r}
}

// vvAdvisory maps a component identity to a published vulnerability.
type vvAdvisory struct {
	// key matches serverInfo.name exactly, ignoring case.
	key string
	// affected joins version bounds with spaces.
	affected string
	// severity for this finding (never above the rule YAML declares).
	severity string
	title    string
	refs     string
	fixed    string
	pkg      string
	note     string
}

// vvTable entries carry their own citations; keep them in step with upstream
// advisories when bumping.
var vvTable = []vvAdvisory{
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.10.28", severity: "medium",
		title: "reference git server repository confinement bypass",
		refs:  "GHSA-w766-5x43-whvw", fixed: "2026.10.28", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.11", severity: "medium",
		title: "reference git server repository configuration command execution",
		refs:  "GHSA-6hqx-gqrx-c5r2", fixed: "2026.11.11", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.28 <2026.11.11", severity: "medium",
		title: "reference git server repository confinement bypass",
		refs:  "GHSA-q74p-4wrc-q7w6", fixed: "2026.11.11", pkg: "mcp-server-git",
		note: "On Windows, check the advisory's remaining junction limitation before relying on repository confinement.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.18", severity: "medium",
		title: "reference git server index path confinement bypass",
		refs:  "GHSA-r2q8-f657-4r56", fixed: "2026.11.18", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.18", severity: "medium",
		title: "reference git server submodule configuration command execution",
		refs:  "GHSA-8wv7-r664-7594", fixed: "2026.11.18", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.11.4 <2026.11.18", severity: "medium",
		title: "reference git server automatic maintenance command execution",
		refs:  "GHSA-h2g3-rwxm-xfm3", fixed: "2026.11.18", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.18", severity: "medium",
		title: "reference git server promisor configuration command execution",
		refs:  "GHSA-87qg-cmw8-jc5m", fixed: "2026.11.18", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.11.4 <2026.11.18", severity: "medium",
		title: "reference git server merge include command execution",
		refs:  "GHSA-9vjp-x34c-xg6v", fixed: "2026.11.18", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.18", severity: "medium",
		title: "reference git server empty driver command execution",
		refs:  "GHSA-pm7p-vphh-2cg7", fixed: "2026.11.18", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.11.18 <2026.11.27", severity: "medium",
		title: "reference git server post-write repository confinement gap",
		refs:  "GHSA-9vjp-x34c-xg6v", fixed: "2026.11.27", pkg: "mcp-server-git",
		note: "The merge include execution path was fixed in 2026.11.18; this range covers the remaining post-write repository check.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.27", severity: "medium",
		title: "reference git server Git LFS configuration command execution",
		refs:  "GHSA-6663-fm5v-gqm5", fixed: "2026.11.27", pkg: "mcp-server-git",
		note: "This path requires Git LFS and an untrusted repository configuration.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.27", severity: "medium",
		title: "reference git server configured root retargeting",
		refs:  "GHSA-3whj-m8jj-x97q", fixed: "2026.11.27", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.11.4 <2026.11.27", severity: "medium",
		title: "reference git server remote credential disclosure",
		refs:  "GHSA-wvv2-676g-r57j", fixed: "2026.11.27", pkg: "mcp-server-git",
		note: "The disclosed credential must be supplied by the host's Git configuration.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.27", severity: "medium",
		title: "reference git server repository path environment disclosure",
		refs:  "GHSA-f33v-89w7-f9vc", fixed: "2026.11.27", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.11.27", severity: "low",
		title: "reference git server alternate object store race",
		refs:  "GHSA-5pwg-5xfw-x322", fixed: "2026.11.27", pkg: "mcp-server-git",
		note: "This race requires a concurrent actor that can rewrite the repository's alternates file.",
	},
	{
		key: "mcp-git", affected: ">=2026.11.4 <2026.11.27", severity: "low",
		title: "reference git server merge overwrites ignored files",
		refs:  "GHSA-qf89-h82f-h5r5", fixed: "2026.11.27", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server repository signing program execution",
		refs:  "GHSA-3r4g-w7c3-fqrx", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server submodule filter execution through git_add",
		refs:  "GHSA-72h3-v69g-xwxj", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server sparse-index filter execution",
		refs:  "GHSA-crwj-9h86-9238", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server core.worktree filter execution",
		refs:  "GHSA-pjvq-3c9r-6h2q", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server hidden Git directory filter execution",
		refs:  "GHSA-xg98-h8vw-5545", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server index symlink file disclosure",
		refs:  "GHSA-22r3-h6hh-63g4", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: "=2026.11.27", severity: "medium",
		title: "reference git server nested submodule helper execution",
		refs:  "GHSA-33p6-82cm-6c2c", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server submodule index symlink overwrite",
		refs:  "GHSA-6c7c-7g2v-v7qx", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server hooks symlink write escape",
		refs:  "GHSA-c3ph-h254-3cg4", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: "=2026.11.27", severity: "medium",
		title: "reference git server symlink root retargeting",
		refs:  "GHSA-f3r7-67gq-3pp6", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <=2026.11.27", severity: "medium",
		title: "reference git server config hook execution during status",
		refs:  "GHSA-j4hr-p3xr-v32q", fixed: "2026.12.5", pkg: "mcp-server-git",
		note: "Requires Git 2.54 or later and a repository-configured hook.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server fake Git directory root retargeting",
		refs:  "GHSA-jc92-w368-24f3", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: "=2026.11.27", severity: "medium",
		title: "reference git server hard-linked reflog confinement escape",
		refs:  "GHSA-m7x8-g56j-mf4q", fixed: "2026.12.5", pkg: "mcp-server-git",
		note: "Requires a hard-linked reflog.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server checkout symlink write escape",
		refs:  "GHSA-v8h9-x96f-6g9w", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <=2026.11.27", severity: "medium",
		title: "reference git server generated config filter execution",
		refs:  "GHSA-vv37-2wgg-9rq6", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <=2026.11.27", severity: "medium",
		title: "reference git server configuration rewrite race",
		refs:  "GHSA-74v6-p7q4-hj96", fixed: "2026.12.5", pkg: "mcp-server-git",
		note: "Requires a concurrent rewrite of .git/config.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference git server external attributes file disclosure",
		refs:  "GHSA-q89q-hqvh-9586", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.28 <2026.12.5", severity: "low",
		title: "reference git server outside symlink path disclosure",
		refs:  "GHSA-6g9w-qjjm-36hh", fixed: "2026.12.5", pkg: "mcp-server-git",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <2026.12.5", severity: "low",
		title: "reference git server forged tree path denial of service",
		refs:  "GHSA-9mfh-3wgg-p688", fixed: "2026.12.5", pkg: "mcp-server-git",
		note: "Requires a forged tree path passed to git_merge.",
	},
	{
		key: "mcp-git", affected: ">=2026.11.4 <2026.12.5", severity: "low",
		title: "reference git server merge deletes submodule files",
		refs:  "GHSA-p8rj-2xm4-cpcj", fixed: "2026.12.5", pkg: "mcp-server-git",
		note: "Requires replacement of a submodule with uncommitted or ignored files.",
	},
	{
		key: "mcp-git", affected: ">=2026.11.4 <2026.12.18", severity: "low",
		title: "reference git server ext remote command credential disclosure",
		refs:  "GHSA-3vc8-qc33-7g2j", fixed: "2026.12.18", pkg: "mcp-server-git",
		note: "Exposure requires an ext:: remote command containing a credential; this scan does not read remotes.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <=2026.12.18", severity: "medium",
		title: "reference git server lazy-fetch error credential disclosure",
		refs:  "GHSA-wmqp-mjqx-wrvr", fixed: "2026.12.25", pkg: "mcp-server-git",
		note: "Exposure requires a partial clone whose remote URL contains a credential; this scan does not read remotes.",
	},
	{
		key: "mcp-git", affected: ">=2026.10.10 <=2026.12.25", severity: "low",
		title: "reference git server remote-helper credential disclosure",
		refs:  "GHSA-767g-jfjh-q6cm", fixed: "2027.1.1", pkg: "mcp-server-git",
		note: "Exposure requires a partial clone whose remote-helper address contains a credential; this scan does not read remotes.",
	},
	{
		key: "serena", affected: "<1.5.2", severity: "high",
		title: "Serena dashboard memory poisoning to RCE via DNS rebinding",
		refs:  "CVE-2026-49471",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.0.1", severity: "medium",
		title: "reference filesystem server path validation mismatch",
		refs:  "GHSA-7rgq-gccq-qphx", fixed: "2.0.1", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.0.1", severity: "low",
		title: "reference filesystem server symlink metadata disclosure",
		refs:  "GHSA-hhwq-wxfx-cj7g", fixed: "2.0.1", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.0.1", severity: "medium",
		title: "reference filesystem server case-variant symlink write escape",
		refs:  "GHSA-4gxg-m5jx-9j57", fixed: "2.0.1", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.0.1", severity: "low",
		title: "reference filesystem server parent-directory write race",
		refs:  "GHSA-53mr-w429-c597", fixed: "2.0.1", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.3.0", severity: "low",
		title: "reference filesystem server read path race",
		refs:  "GHSA-p9cv-8g75-4xcg", fixed: "2.3.0", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.3.0", severity: "low",
		title: "reference filesystem server move source race",
		refs:  "GHSA-7m4x-rv66-mxhh", fixed: "2.3.0", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.4.0", severity: "low",
		title: "reference filesystem server directory listing race",
		refs:  "GHSA-rq2p-q7c4-6g27", fixed: "2.4.0", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=2.4.0 <2.4.1", severity: "low",
		title: "reference filesystem server Windows directory listing race",
		refs:  "GHSA-rq2p-q7c4-6g27", fixed: "2.4.1", pkg: "@modelcontextprotocol/server-filesystem",
		note: "Version 2.4.0 has this remaining gap only on Windows; verify the server host OS.",
	},
	{
		key:      "secure-filesystem-server",
		affected: ">=1.0.0 <2.5.0 || >=2025.7.29 <=2026.8.31", severity: "low",
		title: "reference filesystem server quadratic head and tail reads",
		refs:  "GHSA-rppc-7pwm-qf4p", fixed: "2.5.0", pkg: "@modelcontextprotocol/server-filesystem",
		note: "Date-based releases may report a static server version; verify the installed package before treating a missing match as patched.",
	},
	{
		key: "secure-filesystem-server", affected: ">=2.3.0 <2.4.2", severity: "high",
		title: "reference filesystem server read-only directory bypass on case-insensitive Linux mounts",
		refs:  "GHSA-74fx-4rhc-wgcp", fixed: "2.4.2", pkg: "@modelcontextprotocol/server-filesystem",
		note: "This requires --read-only-dir on a case-insensitive Linux mount.",
	},
	{
		key: "secure-filesystem-server", affected: ">=1.0.0 <2.4.2", severity: "medium",
		title: "reference filesystem server non-UTF-8 allowed-directory path confusion",
		refs:  "GHSA-v9mf-5f74-gfqh", fixed: "2.4.2", pkg: "@modelcontextprotocol/server-filesystem",
		note: "This requires an allowed directory with a non-UTF-8 path.",
	},
	{
		key: "secure-filesystem-server", affected: ">=2.3.0 <2.4.2", severity: "medium",
		title: "reference filesystem server read-only directory move bypass",
		refs:  "GHSA-wvx6-97c6-mr3g", fixed: "2.4.2", pkg: "@modelcontextprotocol/server-filesystem",
		note: "This requires --read-only-dir and an intermediate symlink.",
	},
	{
		key: "secure-filesystem-server", affected: ">=2.3.0 <2.4.2", severity: "medium",
		title: "reference filesystem server read-only directory create race",
		refs:  "GHSA-xchx-7969-4mm4", fixed: "2.4.2", pkg: "@modelcontextprotocol/server-filesystem",
		note: "This requires --read-only-dir and a concurrent actor that can swap a directory.",
	},
	{
		key: "secure-filesystem-server", affected: ">=2.4.2 <2.4.3", severity: "medium",
		title: "reference filesystem server remaining read-only directory write race",
		refs:  "GHSA-xchx-7969-4mm4", fixed: "2.4.3", pkg: "@modelcontextprotocol/server-filesystem",
		note: "This requires --read-only-dir. The 2.4.2 fix left a directory-rename path open; verify local write access.",
	},
	{
		key: "secure-filesystem-server", affected: ">=1.0.0 <2.4.2", severity: "low",
		title: "reference filesystem server symlink error path disclosure",
		refs:  "GHSA-6ffx-f875-85xq", fixed: "2.4.2", pkg: "@modelcontextprotocol/server-filesystem",
	},
	{
		key:      "memory-server",
		affected: ">=1.0.0 <2.2.2", severity: "low",
		title: "reference memory server temporary file permission race",
		refs:  "GHSA-48j5-hj63-c82c", fixed: "2.2.2", pkg: "@modelcontextprotocol/server-memory",
		note: "This requires Linux and a local actor with write access to the shared graph directory.",
	},
	{
		key: "memory-server", affected: ">=1.0.0 <2.2.3", severity: "medium",
		title: "reference memory server graph-file symlink disclosure",
		refs:  "GHSA-72p8-6x4x-6673", fixed: "2.2.3", pkg: "@modelcontextprotocol/server-memory",
		note: "This requires a planted symlink at the memory file path.",
	},
	{
		key: "memory-server", affected: ">=1.0.0 <2.2.3", severity: "low",
		title: "reference memory server lock symlink race",
		refs:  "GHSA-8qfg-5898-h84g", fixed: "2.2.3", pkg: "@modelcontextprotocol/server-memory",
		note: "This requires a concurrent actor with write access to the lock directory.",
	},
	{
		key:      "mcp-servers/everything",
		affected: ">=1.0.0 <2.3.1 || >=2026.1.14 <=2026.8.31", severity: "low",
		title: "reference everything server NAT64 SSRF guard gap",
		refs:  "GHSA-38j4-j742-j7r3", fixed: "2.3.1", pkg: "@modelcontextprotocol/server-everything",
	},
	{
		key: "mcp-servers/everything", affected: ">=1.0.0 <2.4.1", severity: "medium",
		title: "reference everything server one-byte chunk memory exhaustion",
		refs:  "GHSA-669j-gr7x-36h5", fixed: "2.4.1", pkg: "@modelcontextprotocol/server-everything",
		note: "This requires use of gzip-file-as-resource against an attacker-controlled HTTP response.",
	},
	{
		key:      "mcp-fetch",
		affected: ">=2026.10.10 <=2026.10.19", severity: "medium",
		title: "reference fetch server IDNA private-address guard bypass",
		refs:  "GHSA-v38p-wf49-hx2j", fixed: "2026.10.24", pkg: "mcp-server-fetch",
	},
	{
		key:      "mcp-fetch",
		affected: ">=2026.10.10 <=2026.10.19", severity: "low",
		title: "reference fetch server robots.txt redirect bypass",
		refs:  "GHSA-3jqg-r5pp-rmp2", fixed: "2026.10.24", pkg: "mcp-server-fetch",
	},
	{
		key:      "mcp-fetch",
		affected: ">=2026.10.10 <=2026.10.19", severity: "low",
		title: "reference fetch server NAT64 private-address guard bypass",
		refs:  "GHSA-66qx-2266-pmj6", fixed: "2026.10.24", pkg: "mcp-server-fetch",
	},
	{
		key:      "mcp-fetch",
		affected: ">=2026.10.10 <2026.11.11", severity: "low",
		title: "reference fetch server IPv6 site-local guard gap",
		refs:  "GHSA-3rxj-6jhw-qfv7", fixed: "2026.11.11", pkg: "mcp-server-fetch",
	},
	{
		key:      "mcp-fetch",
		affected: ">=2026.10.10 <2026.11.11", severity: "low",
		title: "reference fetch server robots path canonicalization bypass",
		refs:  "GHSA-f9hh-cmx9-2f23", fixed: "2026.11.11", pkg: "mcp-server-fetch",
	},
	{
		key:      "mcp-fetch",
		affected: ">=2026.10.10 <2026.11.27", severity: "low",
		title: "reference fetch server robots path separator bypass",
		refs:  "GHSA-g7v6-hfx3-8rv6", fixed: "2026.11.27", pkg: "mcp-server-fetch",
		note: "This requires an origin that treats backslashes as separators or discards semicolon path parameters.",
	},
	{
		key: "mcp-fetch", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference fetch server page conversion memory exhaustion",
		refs:  "GHSA-3xw7-4r9f-3qf8", fixed: "2026.12.5", pkg: "mcp-server-fetch",
	},
	{
		key: "mcp-fetch", affected: ">=2026.12.5 <2026.12.11", severity: "low",
		title: "reference fetch server remaining page conversion resource limits",
		refs:  "GHSA-3xw7-4r9f-3qf8", fixed: "2026.12.11", pkg: "mcp-server-fetch",
		note: "The 2026.12.5 fix left deadline and process-limit gaps addressed in 2026.12.11.",
	},
	{
		key: "mcp-fetch", affected: ">=2026.10.10 <2026.12.5", severity: "medium",
		title: "reference fetch server robots group memory exhaustion",
		refs:  "GHSA-8hv3-6wmw-hg7m", fixed: "2026.12.5", pkg: "mcp-server-fetch",
	},
	{
		key: "mcp-fetch", affected: ">=2026.10.10 <2026.12.5", severity: "low",
		title: "reference fetch server robots BOM bypass",
		refs:  "GHSA-ggc4-rvqq-2xjh", fixed: "2026.12.5", pkg: "mcp-server-fetch",
	},
	{
		key: "mcp-fetch", affected: ">=2026.10.10 <2026.12.5", severity: "low",
		title: "reference fetch server punycode charset hang",
		refs:  "GHSA-m4f6-xq5r-g74q", fixed: "2026.12.5", pkg: "mcp-server-fetch",
	},
	{
		key: "mcp-fetch", affected: ">=2026.10.10 <2026.12.11", severity: "low",
		title: "reference fetch server uncapped compressed response",
		refs:  "GHSA-hv7x-73r7-c6pf", fixed: "2026.12.11", pkg: "mcp-server-fetch",
		note: "This requires a streaming compressed response that produces little decoded output.",
	},
	{
		key: "mcp-fetch", affected: ">=2026.10.10 <=2026.12.25", severity: "low",
		title: "reference fetch server robots Windows path spelling bypass",
		refs:  "GHSA-787h-3pcj-2q7j", fixed: "2027.1.1", pkg: "mcp-server-fetch",
		note: "This requires a Windows-backed origin that normalizes trailing dots, trailing spaces, or ::$DATA.",
	},
}

func (e *VulnerableVersionExecutor) Execute(ctx context.Context, target string, opts attack.Options) ([]attack.Finding, error) {
	vars := attack.NewVars(target, opts.OOBListenerURL)
	// Inventory is read-only; use the supplied token when the server requires it.
	client := attack.NewHTTPClient(opts, vars)

	return runOnEachWire(ctx, client, vars.BaseURL, func(session mcpSession) ([]attack.Finding, bool) {
		name, version, ok := vvExtractServerInfo(session.RawInit)
		if !ok {
			return nil, false // identity unreadable: nothing assessed on this wire
		}
		return e.matchAdvisories(session.Endpoint, name, version), true
	})
}

// vvExtractServerInfo pulls {name, version} from wherever the wire puts it:
// legacy initialize results carry result.serverInfo; the modern discover
// result carries the same block under result._meta. Both paths are tried on
// any body, since the shapes are unambiguous.
func vvExtractServerInfo(raw []byte) (name, version string, ok bool) {
	var legacy struct {
		Result struct {
			ServerInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &legacy) == nil && legacy.Result.ServerInfo.Name != "" {
		return legacy.Result.ServerInfo.Name, legacy.Result.ServerInfo.Version, true
	}
	var modern struct {
		Result struct {
			Meta map[string]struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"_meta"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &modern) == nil {
		if si, present := modern.Result.Meta[metaServerInfoKey]; present && si.Name != "" {
			return si.Name, si.Version, true
		}
	}
	return "", "", false
}

// metaServerInfoKey is the _meta key carrying server identity on the modern
// wire.
const metaServerInfoKey = "io.modelcontextprotocol/serverInfo"

// matchAdvisories compares one identity against the table. Findings are per
// advisory; a product matching several entries yields several findings, which
// is the honest shape when the ranges differ.
func (e *VulnerableVersionExecutor) matchAdvisories(endpoint, name, version string) []attack.Finding {
	parsed := vvParseVersion(version)
	if strings.EqualFold(name, "secure-filesystem-server") && parsed != nil &&
		vvCompare(parsed, vvParseVersion("0.2.0")) == 0 {
		return []attack.Finding{e.staticFilesystemVersionFinding(endpoint)}
	}

	var findings []attack.Finding
	var unverifiableRefs []string
	seenRefs := make(map[string]bool)
	var matchedName string
	for _, adv := range vvTable {
		if !strings.EqualFold(name, adv.key) {
			continue
		}
		if parsed == nil {
			matchedName = adv.key
			if !seenRefs[adv.refs] {
				unverifiableRefs = append(unverifiableRefs, adv.refs)
				seenRefs[adv.refs] = true
			}
			continue
		}
		inRange, valid := vvMatchesAffected(parsed, adv.affected)
		if !valid {
			findings = append(findings, e.unverifiableFinding(endpoint, adv.key, adv.refs, "unverifiable:"+adv.refs))
			continue
		}
		if !inRange {
			continue
		}
		findings = append(findings, e.finding(endpoint, vvPublicVersion(parsed), adv))
	}
	if len(unverifiableRefs) > 0 {
		return []attack.Finding{e.unverifiableFinding(endpoint, matchedName, strings.Join(unverifiableRefs, ", "), "unverifiable:"+matchedName)}
	}
	return findings
}

func (e *VulnerableVersionExecutor) staticFilesystemVersionFinding(endpoint string) attack.Finding {
	const advisory = "GHSA-rppc-7pwm-qf4p"
	return attack.Finding{
		RuleID:         e.rule.ID,
		RuleName:       e.rule.Name,
		Severity:       "low",
		Confidence:     attack.RiskIndicator,
		Title:          "Filesystem server reports a static version that cannot identify its package release",
		Description:    "The reference filesystem server's older date-based packages can report serverInfo.version 0.2.0. That value cannot establish whether the installed package is affected by " + advisory + ".",
		Evidence:       "endpoint: " + endpoint + "\nserverInfo.name: matched secure-filesystem-server\nserverInfo.version: 0.2.0 (static)\nrelated advisory: " + advisory,
		Remediation:    "Check the installed @modelcontextprotocol/server-filesystem package version. If affected, install 2.5.0 or later explicitly; package managers may rank date-based versions above 2.5.0.",
		TargetURL:      endpoint,
		FingerprintKey: "unmapped:secure-filesystem-server",
	}
}

func (e *VulnerableVersionExecutor) finding(endpoint, version string, adv vvAdvisory) attack.Finding {
	remediation := e.rule.Remediation
	if adv.fixed != "" {
		remediation = fmt.Sprintf("Upgrade %s to %s or later. Verify the installed package and review %s; serverInfo is self-reported.",
			adv.pkg, adv.fixed, adv.refs)
	}
	if adv.note != "" {
		remediation += " " + adv.note
	}
	if adv.key == "mcp-git" {
		remediation = vvGitTrustNote + " " + remediation
	}
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   adv.severity,
		Confidence: attack.RiskIndicator,
		Title:      fmt.Sprintf("MCP server reports %s version %s (%s)", adv.key, version, adv.title),
		Description: fmt.Sprintf(
			"MCP server metadata at %s reports %q version %s, which falls inside "+
				"the affected range %s for %s (%s). The version is self-reported and spoofable, and the "+
				"match does not prove the vulnerable code path is reachable from this surface - verify "+
				"against the advisory before acting.",
			endpoint, adv.key, version, adv.affected, adv.key, adv.refs),
		Evidence: fmt.Sprintf("endpoint: %s\nserverInfo.name: matched %s\nserverInfo.version: %s (suffix omitted)\nmatched: %s %s\nadvisories: %s",
			endpoint, adv.key, version, adv.key, adv.affected, adv.refs),
		Remediation:    remediation,
		TargetURL:      endpoint,
		FingerprintKey: adv.refs,
	}
}

const vvGitTrustNote = "Since 2026.12.11, mcp-server-git trusts repository contents and configuration. " +
	"Only point it at repositories you trust; --repository limits tool arguments, not repository behavior."

// unverifiableFinding reports one lead when version metadata cannot be compared.
func (e *VulnerableVersionExecutor) unverifiableFinding(endpoint, name, refs, fingerprintKey string) attack.Finding {
	remediation := fmt.Sprintf("Verify the installed component version against %s; upgrade if affected.", refs)
	if name == "mcp-git" {
		remediation = vvGitTrustNote + " " + remediation
	}
	return attack.Finding{
		RuleID:     e.rule.ID,
		RuleName:   e.rule.Name,
		Severity:   "low",
		Confidence: attack.RiskIndicator,
		Title:      fmt.Sprintf("MCP server identifies as %s but its version is unverifiable", name),
		Description: fmt.Sprintf(
			"MCP server metadata at %s identifies this server as %s reporting a version that cannot "+
				"be compared with the affected advisories (%s). Whether this deployment is "+
				"affected could not be determined from what the server publishes.",
			endpoint, name, refs),
		Evidence: fmt.Sprintf("endpoint: %s\nserverInfo.name: matched %s\nserverInfo.version: unparseable (value omitted)\nrelated advisories: %s",
			endpoint, name, refs),
		Remediation:    remediation,
		TargetURL:      endpoint,
		FingerprintKey: fingerprintKey,
	}
}

type vvVersion struct {
	parts      []int
	prerelease bool
}

func vvPublicVersion(version *vvVersion) string {
	parts := make([]string, len(version.parts))
	for i, part := range version.parts {
		parts[i] = strconv.Itoa(part)
	}
	label := strings.Join(parts, ".")
	if version.prerelease {
		label += " (prerelease)"
	}
	return label
}

// vvParseVersion accepts dotted versions with optional semver suffixes.
func vvParseVersion(s string) *vvVersion {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "v")
	end := 0
	for end < len(s) {
		c := s[end]
		if (c >= '0' && c <= '9') || c == '.' {
			end++
			continue
		}
		break
	}
	core := s[:end]
	if core == "" || strings.HasPrefix(core, ".") || strings.HasSuffix(core, ".") || strings.Contains(core, "..") {
		return nil
	}
	suffix := s[end:]
	pre, build, hasBuild := strings.Cut(suffix, "+")
	if hasBuild && !vvValidIdentifiers(build) {
		return nil
	}
	if pre != "" && (!strings.HasPrefix(pre, "-") || !vvValidIdentifiers(pre[1:])) {
		return nil
	}
	parts := strings.Split(core, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return &vvVersion{parts: out, prerelease: pre != ""}
}

func vvValidIdentifiers(s string) bool {
	if s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func vvMatchesAffected(version *vvVersion, affected string) (bool, bool) {
	matched := false
	for _, clause := range strings.Split(affected, "||") {
		bounds := strings.Fields(clause)
		if len(bounds) == 0 {
			return false, false
		}
		within := true
		for _, spec := range bounds {
			op, bound, ok := vvParseRange(spec)
			if !ok {
				return false, false
			}
			cmp := vvCompare(version, bound)
			switch op {
			case "<":
				within = within && cmp < 0
			case "<=":
				within = within && cmp <= 0
			case ">":
				within = within && cmp > 0
			case ">=":
				within = within && cmp >= 0
			case "=":
				within = within && cmp == 0
			}
		}
		matched = matched || within
	}
	return matched, true
}

// vvParseRange splits an operator from its stable version bound.
func vvParseRange(r string) (op string, bound *vvVersion, ok bool) {
	switch {
	case strings.HasPrefix(r, "<="):
		op = "<="
	case strings.HasPrefix(r, "<"):
		op = "<"
	case strings.HasPrefix(r, ">="):
		op = ">="
	case strings.HasPrefix(r, ">"):
		op = ">"
	case strings.HasPrefix(r, "="):
		op = "="
	default:
		return "", nil, false
	}
	bound = vvParseVersion(r[len(op):])
	return op, bound, bound != nil && !bound.prerelease
}

// vvCompare compares two dotted-numeric versions segment by segment; missing
// segments read as zero, so 1.0 == 1.0.0.
func vvCompare(a, b *vvVersion) int {
	n := len(a.parts)
	if len(b.parts) > n {
		n = len(b.parts)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a.parts) {
			av = a.parts[i]
		}
		if i < len(b.parts) {
			bv = b.parts[i]
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	if a.prerelease && !b.prerelease {
		return -1
	}
	if !a.prerelease && b.prerelease {
		return 1
	}
	return 0
}
