# Benchmark: `spring-projects/spring-petclinic`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`spring-projects/spring-petclinic`](https://github.com/spring-projects/spring-petclinic) |
| Commit | `3be767b` |
| Suite | `app` |
| Kind | `clean` |
| Note | official Spring Boot reference application (Java) |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 123 |
| Total findings | 21 |
| Priorities | P0: **0** · P1: 5 · P2: 8 · P3: 8 |

## Findings by pack

| Pack | Count |
|---|---:|
| `k8s` | 12 |
| `ci` | 5 |
| `compose` | 2 |
| `container` | 2 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `ci/no-explicit-permissions` | 3 | P3 |
| `ci/unpinned-third-party-action` | 2 | P1 |
| `compose/no-resource-limits` | 2 | P2 |
| `k8s/automount-service-account-token` | 2 | P3 |
| `k8s/missing-seccomp-profile` | 2 | P2 |
| `k8s/no-resource-limits` | 2 | P2 |
| `k8s/unconfined-apparmor` | 2 | P1 |
| `k8s/writable-root-filesystem` | 2 | P3 |
| `container/runs-as-root` | 1 | P1 |
| `container/unpinned-digest` | 1 | P3 |
| `k8s/nodeport-service` | 1 | P2 |
| `k8s/untagged-image` | 1 | P2 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/deploy-and-test-cluster.yml:20` | Third-party action pinned to a mutable ref: helm/kind-action@v1.15.2 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/gradle-build.yml:28` | Third-party action pinned to a mutable ref: gradle/actions/setup-gradle@v6.4.1 |
| P1 | `container/runs-as-root` | `.devcontainer/Dockerfile:3` | Final image stage never sets USER, so the container runs as root |
| P1 | `k8s/unconfined-apparmor` | `k8s/db.yml:28` | Pod container missing AppArmor profile annotation or explicitly set to unconfined |
| P1 | `k8s/unconfined-apparmor` | `k8s/petclinic.yml:15` | Pod container missing AppArmor profile annotation or explicitly set to unconfined |
| P2 | `compose/no-resource-limits` | `docker-compose.yml:3` | Service sets no memory or CPU limits |
| P2 | `compose/no-resource-limits` | `docker-compose.yml:15` | Service sets no memory or CPU limits |
| P2 | `k8s/missing-seccomp-profile` | `k8s/db.yml:28` | Pod does not enforce RuntimeDefault or Localhost seccompProfile |
| P2 | `k8s/missing-seccomp-profile` | `k8s/petclinic.yml:15` | Pod does not enforce RuntimeDefault or Localhost seccompProfile |
| P2 | `k8s/no-resource-limits` | `k8s/db.yml:28` | Container sets no resources.limits |
| P2 | `k8s/no-resource-limits` | `k8s/petclinic.yml:15` | Container sets no resources.limits |
| P2 | `k8s/nodeport-service` | `k8s/petclinic.yml:2` | Service is of type NodePort |
| P2 | `k8s/untagged-image` | `k8s/petclinic.yml:15` | Container image has no tag, so it resolves to :latest: dsyer/petclinic |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/deploy-and-test-cluster.yml:14` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/gradle-build.yml:13` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `ci/no-explicit-permissions` | `.github/workflows/maven-build.yml:13` | No explicit permissions block, so the workflow inherits the repository default |
| P3 | `container/unpinned-digest` | `.devcontainer/Dockerfile:3` | Base image is not pinned to a digest: mcr.microsoft.com/vscode/devcontainers/java:0-${VARIANT} |
| P3 | `k8s/automount-service-account-token` | `k8s/db.yml:28` | Pod does not disable automountServiceAccountToken |
| P3 | `k8s/automount-service-account-token` | `k8s/petclinic.yml:15` | Pod does not disable automountServiceAccountToken |
| P3 | `k8s/writable-root-filesystem` | `k8s/db.yml:28` | Container does not set readOnlyRootFilesystem |
| P3 | `k8s/writable-root-filesystem` | `k8s/petclinic.yml:15` | Container does not set readOnlyRootFilesystem |

