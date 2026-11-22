# Diff: Incremental Git Hunk Security Scanner

Scan only uncommitted working-tree or staged git diff hunks (plus untracked files) to verify whether your recent edits introduced security vulnerabilities without drowning in pre-existing repository debt.

## 1. When to run

Run `diff` immediately after completing a set of code edits or before committing a change:

```bash
airtight diff --compact
```

Options:
- `--compact` / `--agent`: single-line, token-optimized output per finding (`[PRIORITY/SEVERITY] file:line rule-id (CWE) [FIXABLE] — fix`).
- `--staged`: scan only changes staged in the git index (`git diff --staged`).
- `--ref <git-ref>`: compare the working tree against a specific branch or commit (default: `HEAD`).
- `--base <branch>`: three-dot PR merge-base diff (`<branch>...HEAD`), ideal for pull requests.
- `--tier immediate`: restrict to high-confidence hook-tier rules.
- `--format pr-comments`: emit GitHub PR inline review comment JSON with embedded ```` ```suggestion ```` blocks for mechanical fixes.
- `--json`: machine-readable output including `fixAvailable` and `suggestedFixDiff` unified patch previews.

If the diff modifies authentication, authorization, middleware, validation schemas, or tenant scoping, escalate by running `airtight-reviewer` and `airtight-verifier` scoped to the changed hunks and their immediate callers.

Exit codes:
- `0`: no findings on any added or modified lines in the diff.
- `2`: one or more findings introduced in the modified hunks.

## 2. How hunk filtering works

Unlike `--since <ref>`, which scans entire modified files from top to bottom, `airtight diff` parses `git diff --unified=0` hunk headers (`@@ -a,b +c,d @@`) and filters findings strictly to the added or modified line ranges (`+c..c+d-1`), while still running whole-file and cross-file taint analysis so dataflow from untouched lines into newly edited sinks is caught.

When a finding on a modified line matches a mechanical fixer in `airtight fix`, the JSON output automatically attaches `fixAvailable: true` and `suggestedFixDiff` so an agent can apply the surgical patch immediately. For non-mechanical findings, rank them using [severity.md](severity.md) and remediate the root cause.

## The way this command fails

**Assuming a clean diff means the modified endpoint is secure.** `airtight diff` proves that the lines you just added or modified did not introduce a known sink or secret on those specific lines. It does not prove that an existing sink ten lines below your edit is still safe if your edit removed an upstream authentication check, widened a schema, or changed a variable's taint source. If your diff touches authentication, middleware, validation schemas, or tenant scoping, inspect the whole route handler rather than trusting line-range filtering alone.
