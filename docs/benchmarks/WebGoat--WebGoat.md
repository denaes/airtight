# Benchmark: `WebGoat/WebGoat`

[← All benchmark reports](README.md) · [Benchmark overview](../benchmark.md)

| Field | Value |
|---|---|
| Repository | [`WebGoat/WebGoat`](https://github.com/WebGoat/WebGoat) |
| Commit | `06a8609` |
| Suite | `app` |
| Kind | `vulnerable` |
| Note | OWASP vulnerable Java/Spring Boot web application |
| Airtight version | `v0.16.3` |
| Scan date | 2026-12-20 |
| Scan mode | `detect --no-config --offline --json .` (static deterministic rules) |
| Files scanned | 1576 |
| Total findings | 84 |
| Priorities | P0: **15** · P1: 37 · P2: 23 · P3: 9 |

## Findings by pack

| Pack | Count |
|---|---:|
| `secret` | 27 |
| `js` | 25 |
| `java` | 19 |
| `ci` | 12 |
| `container` | 1 |

## Findings by rule

| Rule | Count | Highest priority |
|---|---:|---|
| `js/prototype-pollution` | 17 | P1 |
| `secret/jwt-with-claims` | 13 | P2 |
| `ci/unpinned-third-party-action` | 10 | P1 |
| `java/sql-concatenation` | 9 | P0 |
| `secret/high-entropy-assignment` | 9 | P2 |
| `js/inner-html-assignment` | 8 | P1 |
| `secret/private-key-pem` | 5 | P0 |
| `java/insecure-random` | 4 | P1 |
| `ci/no-explicit-permissions` | 2 | P3 |
| `java/insecure-deserialization` | 2 | P0 |
| `java/spring-csrf-disabled` | 2 | P1 |
| `container/unpinned-digest` | 1 | P3 |
| `java/weak-hash` | 1 | P1 |
| `java/xxe-parser` | 1 | P1 |

## Sample top findings (up to 25)

| Priority | Rule | Location | Message |
|---|---|---|---|
| P0 | `java/insecure-deserialization` | `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45` | ObjectInputStream or XMLDecoder deserializes untrusted streams, allowing remote code execution via gadget chains |
| P0 | `java/insecure-deserialization` | `src/main/java/org/owasp/webgoat/lessons/deserialization/SerializationHelper.java:23` | ObjectInputStream or XMLDecoder deserializes untrusted streams, allowing remote code execution via gadget chains |
| P0 | `java/sql-concatenation` | `src/it/java/org/owasp/webgoat/integration/SqlInjectionAdvancedIntegrationTest.java:77` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionAdvancedBlindArticle.java:32` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallenge.java:59` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5a.java:48` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `java/sql-concatenation` | `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138` | SQL statement executed with dynamic string concatenation instead of PreparedStatement parameters |
| P0 | `secret/private-key-pem` | `src/it/java/org/owasp/webgoat/playwright/webgoat/lessons/PostQuantumMigrationsLessonUITest.java:108` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:49` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:137` | Private key material committed to source |
| P0 | `secret/private-key-pem` | `src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/MlDsaChallenge.java:57` | Private key material committed to source |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/build.yml:28` | Third-party action pinned to a mutable ref: pre-commit/action@v3.0.1 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/build.yml:30` | Third-party action pinned to a mutable ref: pre-commit-ci/lite-action@v1.2.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:53` | Third-party action pinned to a mutable ref: softprops/action-gh-release@v3 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:64` | Third-party action pinned to a mutable ref: docker/setup-qemu-action@v4.2.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:69` | Third-party action pinned to a mutable ref: docker/setup-buildx-action@v4 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:72` | Third-party action pinned to a mutable ref: docker/login-action@v4.8.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:78` | Third-party action pinned to a mutable ref: docker/build-push-action@v7.3.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:91` | Third-party action pinned to a mutable ref: docker/build-push-action@v7.3.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:130` | Third-party action pinned to a mutable ref: devops-infra/action-commit-push@v1.5.0 |
| P1 | `ci/unpinned-third-party-action` | `.github/workflows/release.yml:138` | Third-party action pinned to a mutable ref: devops-infra/action-pull-request@v1.4.0 |

