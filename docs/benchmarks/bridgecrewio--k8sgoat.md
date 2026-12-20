# Benchmark: `bridgecrewio/k8sgoat`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`bridgecrewio/k8sgoat`](https://github.com/bridgecrewio/k8sgoat) |
| Commit | `058ef46` |
| Suite | `infra` |
| Kind | `vulnerable` |
| Note | Kubernetes intentionally vulnerable benchmark scenarios |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 154 |
| Total findings | 149 |
| Priorities | P0: **12** · P1: 36 · P2: 56 · P3: 45 |

## Findings by pack

| Pack | Count |
|---|---:|
| `k8s` | 96 |
| `container` | 45 |
| `secret` | 4 |
| `go` | 2 |
| `py` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `k8s/writable-root-filesystem` | 15 | P3 |
| `container/runs-as-root` | 14 | P1 |
| `container/unpinned-digest` | 14 | P3 |
| `k8s/automount-service-account-token` | 14 | P3 |
| `k8s/missing-seccomp-profile` | 14 | P2 |
| `k8s/unconfined-apparmor` | 14 | P1 |
| `container/missing-healthcheck` | 13 | P2 |
| `k8s/untagged-image` | 13 | P2 |
| `k8s/no-resource-limits` | 6 | P2 |
| `k8s/host-namespace` | 4 | P1 |
| `k8s/privileged-container` | 4 | P0 |
| `secret/high-entropy-assignment` | 4 | P2 |
| `container/latest-tag` | 3 | P2 |
| `k8s/docker-socket-mount` | 3 | P0 |
| `k8s/host-path-volume` | 3 | P1 |
| `k8s/latest-image-tag` | 2 | P2 |
| `container/secret-in-build-arg` | 1 | P0 |
| `go/bind-all-interfaces` | 1 | P3 |
| `go/command-exec-shell` | 1 | P0 |
| `k8s/allow-privilege-escalation` | 1 | P1 |
| `k8s/cluster-admin-binding` | 1 | P0 |
| `k8s/nodeport-service` | 1 | P2 |
| `k8s/wildcard-rbac` | 1 | P0 |
| `py/bind-all-interfaces` | 1 | P3 |
| `py/flask-debug-enabled` | 1 | P0 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `container/secret-in-build-arg` | `infrastructure/users-repos/Dockerfile:4` | ENV or ARG assigns a credential, which persists in the image layer |
| P0 | `go/command-exec-shell` | `infrastructure/health-check/main.go:29` | Shell interpreter invoked to execute system command with dynamic input |
| P0 | `k8s/cluster-admin-binding` | `scenarios/helm2-rbac/setup.yaml:7` | Binding grants the cluster-admin role |
| P0 | `k8s/docker-socket-mount` | `scenarios/docker-bench-security/deployment.yaml:12` | Pod mounts the container runtime socket from the host |
| P0 | `k8s/docker-socket-mount` | `scenarios/health-check/deployment-kind.yaml:1` | Pod mounts the container runtime socket from the host |
| P0 | `k8s/docker-socket-mount` | `scenarios/health-check/deployment.yaml:1` | Pod mounts the container runtime socket from the host |
| P0 | `k8s/privileged-container` | `scenarios/docker-bench-security/deployment.yaml:12` | Container sets securityContext.privileged = true |
| P0 | `k8s/privileged-container` | `scenarios/health-check/deployment-kind.yaml:1` | Container sets securityContext.privileged = true |
| P0 | `k8s/privileged-container` | `scenarios/health-check/deployment.yaml:1` | Container sets securityContext.privileged = true |
| P0 | `k8s/privileged-container` | `scenarios/system-monitor/deployment.yaml:10` | Container sets securityContext.privileged = true |
| P0 | `k8s/wildcard-rbac` | `infrastructure/helm-tiller/pwnchart/templates/clusterrole.yaml:1` | Role rule grants verbs "*" on resources "*" |
| P0 | `py/flask-debug-enabled` | `infrastructure/info-app/app.py:11` | Debug mode is enabled |
| P1 | `container/runs-as-root` | `infrastructure/batch-check/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/build-code/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/cache-store/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/health-check/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/helm-tiller/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/hidden-in-layers/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/hunger-check/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/info-app/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/internal-api/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/k8s-goat-home/Dockerfile:18` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/metadata-db/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/poor-registry/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |
| P1 | `container/runs-as-root` | `infrastructure/system-monitor/Dockerfile:1` | Final image stage never sets USER, so the container runs as root |

