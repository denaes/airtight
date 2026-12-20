# Benchmark: `aws-samples/serverless-patterns`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`aws-samples/serverless-patterns`](https://github.com/aws-samples/serverless-patterns) |
| Commit | `d6b7ed3a` |
| Suite | `infra` |
| Kind | `sample` |
| Note | 12k-file community SAM/CFN sample collection (informational; samples intentionally omit hardening) |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 12405 |
| Total findings | 629 |
| Priorities | P0: **105** · P1: 140 · P2: 294 · P3: 90 |

## Findings by pack

| Pack | Count |
|---|---:|
| `container` | 184 |
| `dep` | 182 |
| `cfn` | 87 |
| `terraform` | 71 |
| `py` | 56 |
| `js` | 27 |
| `secret` | 18 |
| `ci` | 2 |
| `ai` | 1 |
| `cloudflare` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `dep/pip-unpinned` | 162 | P2 |
| `cfn/s3-public-access` | 86 | P0 |
| `container/unpinned-digest` | 76 | P3 |
| `container/missing-healthcheck` | 54 | P2 |
| `container/runs-as-root` | 45 | P1 |
| `terraform/sqs-unencrypted` | 29 | P2 |
| `terraform/iam-wildcard-resource` | 26 | P2 |
| `js/eval-dynamic` | 19 | P1 |
| `dep/wildcard-version` | 16 | P1 |
| `secret/high-entropy-assignment` | 15 | P2 |
| `py/random-for-secret` | 13 | P1 |
| `py/bind-all-interfaces` | 7 | P3 |
| `py/eval-exec` | 7 | P1 |
| `py/cert-reqs-none` | 6 | P1 |
| `py/jwt-algorithm-none` | 6 | P0 |
| `terraform/open-ingress` | 5 | P1 |
| `container/explicit-root-user` | 4 | P1 |
| `js/inner-html-assignment` | 4 | P2 |
| `py/jwt-decode-unverified` | 4 | P1 |
| `py/yaml-unsafe-load` | 4 | P1 |
| `terraform/lb-http-listener` | 4 | P2 |
| `js/unbounded-decompression` | 3 | P1 |
| `py/cors-wildcard` | 3 | P1 |
| `terraform/hardcoded-credential` | 3 | P0 |
| `ci/unpinned-third-party-action` | 2 | P1 |
| `container/curl-pipe-shell` | 2 | P1 |
| `container/latest-tag` | 2 | P2 |
| `dep/install-script` | 2 | P2 |
| `dep/pip-trusted-host` | 2 | P0 |
| `py/tarfile-extractall` | 2 | P1 |
| `py/weak-password-hash` | 2 | P0 |
| `secret/private-key-pem` | 2 | P0 |
| `terraform/sqs-sns-public-policy` | 2 | P1 |
| `ai/client-model-api-key` | 1 | P0 |
| `cfn/security-group-ingress-open` | 1 | P0 |
| `cloudflare/cors-origin-wildcard` | 1 | P0 |
| `container/sudo-in-image` | 1 | P2 |
| `js/tls-verification-disabled` | 1 | P0 |
| `py/unbounded-decompression` | 1 | P1 |
| `py/zipfile-extractall` | 1 | P1 |
| `secret/jwt-with-claims` | 1 | P2 |
| `terraform/open-ingress-sensitive-port` | 1 | P0 |
| `terraform/weak-tls-policy` | 1 | P2 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `ai/client-model-api-key` | `appsync-events-bedrock/typescript/cdk/demo-app/src/ChatComponent.tsx:164` | Model provider API key is exposed in client-side bundle or window object |
| P0 | `cfn/s3-public-access` | `apigw-direct-s3-lambda/dotnet/sam/template.yaml:8` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `apigw-lambda-healthscribe/python/sam/template.yaml:10` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `apigw-lambda-sfn-transcribe-translate-polly/nodejs/sam/template.yaml:98` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `apigw-lambda-translate-polly-s3/python/sam/template.yaml:13` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `apigw-websocket-api-bedrock-streaming/python/sam/template.yaml:236` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `appsync-lambda-kendra/python/sam/template.yaml:106` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `awstransfer-lambda/python/sam/template.yaml:18` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `awstransfer-s3/sam/template-sftp-connector.yaml:27` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `awstransfer-s3/sam/template-sftp-server.yaml:18` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `cloudfront-apigw-rest-api-lambda-dynamodb/nodejs/sam/template.yaml:123` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `cloudtrail-lambda-slack/python/sam/template.yml:20` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `codecommit-s3/python/sam/template.yaml:9` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `dynamodb-glue-transform/python/sam/src/template.yml:38` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `eventbridge-schedule-to-ssm/sam/template.yaml:20` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `firehose-transformation/go/sam/template.yml:28` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `firehose-transformation/java/sam/template.yaml:25` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `firehose-transformation/nodejs/sam/template.yaml:25` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `firehose-transformation/python/sam/template.yaml:31` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `iot-s3/sam/template.yaml:11` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `kds-kdf-opensearch/sam/template.yaml:99` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `kinesis-data-stream-firehose-apigw/python/sam/template.yaml:114` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `kinesis-data-stream-firehose-s3/java/sam/template.yml:15` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `lambda-extension-telemetryapi-s3/python/sam/template.yaml:43` | S3 bucket allows public access or disables public access block |
| P0 | `cfn/s3-public-access` | `lambda-firehose-s3/java/sam/template.yml:51` | S3 bucket allows public access or disables public access block |

