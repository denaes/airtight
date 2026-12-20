# Benchmark: `adeyosemanputra/pygoat`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`adeyosemanputra/pygoat`](https://github.com/adeyosemanputra/pygoat) |
| Commit | `2aa4cc1` |
| Suite | `app` |
| Kind | `vulnerable` |
| Note | OWASP vulnerable Python/Django web application |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 451 |
| Total findings | 173 |
| Priorities | P0: **33** · P1: 36 · P2: 54 · P3: 50 |

## Findings by pack

| Pack | Count |
|---|---:|
| `container` | 76 |
| `py` | 61 |
| `compose` | 29 |
| `secret` | 5 |
| `ci` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `compose/no-resource-limits` | 26 | P2 |
| `container/unpinned-digest` | 26 | P3 |
| `container/missing-healthcheck` | 25 | P2 |
| `container/runs-as-root` | 25 | P1 |
| `py/bind-all-interfaces` | 23 | P3 |
| `py/flask-debug-enabled` | 21 | P0 |
| `py/random-for-secret` | 4 | P1 |
| `compose/docker-socket-mount` | 3 | P0 |
| `py/csrf-exempt` | 3 | P1 |
| `py/weak-password-hash` | 3 | P0 |
| `secret/high-entropy-assignment` | 3 | P2 |
| `py/eval-exec` | 2 | P1 |
| `py/pickle-loads` | 2 | P0 |
| `ci/no-explicit-permissions` | 1 | P3 |
| `ci/unpinned-third-party-action` | 1 | P1 |
| `py/sql-fstring` | 1 | P0 |
| `py/subprocess-shell-true` | 1 | P1 |
| `py/yaml-unsafe-load` | 1 | P0 |
| `secret/aws-access-key-id` | 1 | P0 |
| `secret/stripe-live-key` | 1 | P0 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `compose/docker-socket-mount` | `docker-compose.yml:13` | Container mounts the Docker daemon control socket |
| P0 | `compose/docker-socket-mount` | `docker-compose.yml:28` | Container mounts the Docker daemon control socket |
| P0 | `compose/docker-socket-mount` | `docker-compose.yml:47` | Container mounts the Docker daemon control socket |
| P0 | `py/flask-debug-enabled` | `challenge/labs/bopla_lab/app.py:152` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `challenge/labs/business_logic_lab/app.py:200` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `challenge/labs/security_headers_lab/app.py:233` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/a9_uckv_lab/app.py:124` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/auth_failure_lab/app.py:238` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/broken_access_lab/main.py:70` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/broken_auth_lab/app.py:147` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/command_injection_lab/app.py:60` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/dependency_attack_lab/app.py:198` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/insecure_design_lab/app.py:153` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/insufficient_logging_lab/app.py:96` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/open_source_library_attack_lab/app.py:259` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/package_injection_lab/app.py:260` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/sde/app.py:49` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/sec_misconfig/app.py:135` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/sensitive_data_exposure/sensitive_data_lab/settings.py:11` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/software_integrity_lab/app.py:90` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/sql_injection_lab/app.py:78` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/template_injection_lab/app.py:123` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `dockerized_labs/xxe_lab/app.py:95` | Debug mode is enabled |
| P0 | `py/flask-debug-enabled` | `pygoat/settings.py:28` | Debug mode is enabled |
| P0 | `py/pickle-loads` | `dockerized_labs/insec_des_lab/main.py:40` | Data is deserialized with pickle |

