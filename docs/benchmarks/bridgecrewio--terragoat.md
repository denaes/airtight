# Benchmark: `bridgecrewio/terragoat`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`bridgecrewio/terragoat`](https://github.com/bridgecrewio/terragoat) |
| Commit | `729f8da` |
| Suite | `infra` |
| Kind | `vulnerable` |
| Note | Bridgecrew vulnerable Terraform benchmark |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 69 |
| Total findings | 34 |
| Priorities | P0: **7** · P1: 8 · P2: 13 · P3: 6 |

## Findings by pack

| Pack | Count |
|---|---:|
| `terraform` | 16 |
| `secret` | 9 |
| `ci` | 7 |
| `container` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `secret/high-entropy-assignment` | 9 | P2 |
| `terraform/hardcoded-credential` | 4 | P0 |
| `ci/no-explicit-permissions` | 3 | P3 |
| `ci/unpinned-third-party-action` | 3 | P1 |
| `terraform/iam-wildcard-resource` | 2 | P2 |
| `terraform/lambda-env-secret` | 2 | P2 |
| `ci/self-hosted-runner` | 1 | P3 |
| `container/runs-as-root` | 1 | P1 |
| `container/unpinned-digest` | 1 | P3 |
| `terraform/azure-disk-unencrypted` | 1 | P1 |
| `terraform/gcp-sql-unencrypted` | 1 | P1 |
| `terraform/gcp-storage-public` | 1 | P0 |
| `terraform/kms-rotation-disabled` | 1 | P3 |
| `terraform/open-ingress` | 1 | P1 |
| `terraform/open-ingress-sensitive-port` | 1 | P0 |
| `terraform/rds-publicly-accessible` | 1 | P0 |
| `terraform/rds-unencrypted` | 1 | P1 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `terraform/gcp-storage-public` | `terraform/gcp/gcs.tf:17` | GCP storage bucket IAM grants access to allUsers or allAuthenticatedUsers |
| P0 | `terraform/hardcoded-credential` | `terraform/aws/lambda.tf:43` | Attribute access_key is assigned a literal credential |
| P0 | `terraform/hardcoded-credential` | `terraform/aws/lambda.tf:43` | Attribute secret_key is assigned a literal credential |
| P0 | `terraform/hardcoded-credential` | `terraform/aws/providers.tf:7` | Attribute access_key is assigned a literal credential |
| P0 | `terraform/hardcoded-credential` | `terraform/aws/providers.tf:7` | Attribute secret_key is assigned a literal credential |
| P0 | `terraform/open-ingress-sensitive-port` | `terraform/aws/ec2.tf:90` | Security group opens an administrative port to 0.0.0.0/0 |
| P0 | `terraform/rds-publicly-accessible` | `terraform/aws/db-app.tf:1` | Database instance sets publicly_accessible = true |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/build.yaml:14` | Third-party action pinned to a mutable ref: bridgecrewio/yor-action@main |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/pull_request.yaml:12` | Third-party action pinned to a mutable ref: bridgecrewio/checkov-action@master |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/semgrep.yml:14` | Third-party action pinned to a mutable ref: returntocorp/semgrep-action@v1 |
| P1 | `container/runs-as-root` | `terraform/aws/resources/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `terraform/azure-disk-unencrypted` | `terraform/azure/storage.tf:1` | Azure managed disk has encryption settings disabled or missing |
| P1 | `terraform/gcp-sql-unencrypted` | `terraform/gcp/big_data.tf:8` | Cloud SQL ip_configuration disables SSL enforcement or allows authorized networks from 0.0.0.0/0 |
| P1 | `terraform/open-ingress` | `terraform/aws/ec2.tf:83` | Ingress rule allows traffic from 0.0.0.0/0 |
| P1 | `terraform/rds-unencrypted` | `terraform/aws/db-app.tf:1` | Database sets storage_encrypted = false |
| P2 | `secret/high-entropy-assignment` | `terraform/aws/lambda.tf:46` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/aws/providers.tf:11` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/azure/mssql.tf:26` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/azure/mssql.tf:45` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/azure/mssql.tf:64` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/azure/mssql.tf:83` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/azure/mssql.tf:102` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/azure/mssql.tf:121` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `secret/high-entropy-assignment` | `terraform/azure/mssql.tf:140` | A high-entropy literal is assigned to a credential-shaped name |
| P2 | `terraform/iam-wildcard-resource` | `terraform/aws/db-app.tf:1` | IAM policy document allows Resource "*" |

