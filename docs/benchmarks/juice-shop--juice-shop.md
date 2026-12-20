# Benchmark: `juice-shop/juice-shop`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`juice-shop/juice-shop`](https://github.com/juice-shop/juice-shop) |
| Commit | `2ce4a9b` |
| Suite | `app` |
| Kind | `vulnerable` |
| Note | OWASP flagship modern vulnerable web app |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 1204 |
| Total findings | 123 |
| Priorities | P0: **11** · P1: 32 · P2: 51 · P3: 29 |

## Findings by pack

| Pack | Count |
|---|---:|
| `secret` | 44 |
| `js` | 22 |
| `ci` | 16 |
| `terraform` | 15 |
| `ai` | 12 |
| `container` | 8 |
| `compose` | 5 |
| `dep` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `secret/high-entropy-assignment` | 32 | P2 |
| `ci/no-explicit-permissions` | 13 | P3 |
| `ai/hidden-unicode-instructions` | 12 | P1 |
| `terraform/open-ingress` | 10 | P1 |
| `secret/jwt-with-claims` | 9 | P3 |
| `js/nosql-injection` | 7 | P0 |
| `compose/no-resource-limits` | 5 | P2 |
| `js/eval-dynamic` | 5 | P1 |
| `terraform/lb-http-listener` | 5 | P2 |
| `container/unpinned-digest` | 4 | P3 |
| `ci/unpinned-third-party-action` | 3 | P1 |
| `container/missing-healthcheck` | 3 | P2 |
| `js/inner-html-assignment` | 3 | P2 |
| `js/jwt-verify-without-algorithms` | 3 | P1 |
| `secret/private-key-pem` | 3 | P0 |
| `container/runs-as-root` | 1 | P2 |
| `dep/install-script` | 1 | P2 |
| `js/jwt-decode-unverified` | 1 | P2 |
| `js/math-random-for-secret` | 1 | P1 |
| `js/sql-string-concat` | 1 | P0 |
| `js/sql-template-interpolation` | 1 | P1 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `js/nosql-injection` | `data/static/codefixes/chatbotGreedyInjectionChallenge_1.ts:66` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/nosql-injection` | `data/static/codefixes/chatbotGreedyInjectionChallenge_2_correct.ts:67` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/nosql-injection` | `data/static/codefixes/chatbotGreedyInjectionChallenge_3.ts:67` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/nosql-injection` | `data/static/codefixes/chatbotGreedyInjectionChallenge_4.ts:67` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/nosql-injection` | `routes/chat.ts:150` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/nosql-injection` | `routes/showProductReviews.ts:36` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/nosql-injection` | `routes/trackOrder.ts:18` | NoSQL query document or $where expression constructed with unvalidated input |
| P0 | `js/sql-string-concat` | `data/static/codefixes/dbSchemaChallenge_1.ts:5` | SQL statement built by concatenating a variable |
| P0 | `secret/private-key-pem` | `infrastructure/terraform/networking.tf:171` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `lib/insecurity.ts:21` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `terraform/networking.tf:171` | Private key material committed to source |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/fa_IR.json:15` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/fa_IR.json:19` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/fa_IR.json:23` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/fa_IR.json:45` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/fa_IR.json:79` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/fa_IR.json:275` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/fa_IR.json:279` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `data/static/i18n/zh_TW.json:372` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `frontend/src/assets/i18n/fa_IR.json:349` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `frontend/src/assets/i18n/pt_PT.json:450` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `frontend/src/assets/i18n/pt_PT.json:462` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ai/hidden-unicode-instructions` | `frontend/src/assets/i18n/pt_PT.json:548` | Hidden zero-width or invisible Unicode characters detected in context or code |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/ci.yml:197` | Third-party action pinned to a mutable ref: coverallsapp/github-action@v2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/image_actions.yml:31` | Third-party action pinned to a mutable ref: calibreapp/image-actions@main |

