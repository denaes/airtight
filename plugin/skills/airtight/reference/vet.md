Vet MCP servers, agent skills, plugins, and IDE/agent configurations **before** installing or enabling them, and inventory shadow-AI configs across a workspace.

## Run

1. Vet a candidate MCP server, skill, plugin, or config file:
   ```bash
   airtight vet path/to/mcp-or-skill
   ```
2. Compact single-line output for agents, or JSON for CI policy gates:
   ```bash
   airtight vet path/to/mcp-or-skill --compact
   airtight vet path/to/mcp-or-skill --json
   ```
3. Inventory shadow-AI configs (MCP servers, skills, rules files, harness settings, IDE extensions):
   ```bash
   airtight vet --inventory
   airtight vet --inventory --home
   ```

Exit codes:
- `0`: `PASS` (no high/critical/medium risks found, or no high/critical assets in inventory).
- `2`: `REVIEW` or `BLOCK` (issues require inspection or removal before enabling).

## What it checks

Strictly static and read-only — `vet` never executes scanned packages, install scripts, or MCP servers:
- **MCP config & tool schemas**: raw shell binaries (`bash`, `sh`, `cmd`, `powershell`), root/home filesystem arguments (`/`, `C:\`, `~`), unpinned `npx -y` / `uvx --yes` / `bunx -y` auto-installs, plaintext `http://` remote endpoints, plaintext secrets in `env` blocks (values are always redacted), high-privilege tool names, and prompt injection inside tool descriptions.
- **Manifest & install-time risks**: `package.json` `preinstall`/`install`/`postinstall`/`prepare` lifecycle scripts and wildcard/git dependencies.
- **Prompt poisoning & hidden Unicode**: reuses `shield` across markdown, prompt, config, and script files.
- **Deterministic rule packs**: runs `ai`, `dep`, `secret`, and `ci` rules across the target directory.

## The way this command fails

**Treating a static `PASS` on a remote package name or wrapper as a runtime guarantee.** `vet` inspects only what is present on disk inside the target path. If an MCP server uses an unpinned auto-install command, fetches code at runtime, or loads remote tool descriptions after startup, a clean scan of the wrapper config does not prove the downloaded code is safe. Pin versions to exact releases or commit SHAs, and enable `airtight hooks pretool on` to enforce tool-call guardrails outside the model prompt.
