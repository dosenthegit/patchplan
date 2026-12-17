# Enterprise CI/CD verification

This correction is based on the maintainer's Patchplan Enterprise 3.0.0 source baseline. Server and agent versions remain 3.0.0. There are no Home Edition files or changes.

## GitHub Actions

- Pull requests and non-default branch pushes verify without publication. Default-branch builds retain the existing audited dependency-refresh and publication behavior.
- Windows tests still run on Windows PowerShell 5.1 and PowerShell 7 before the image job. The Linux tests use Go 1.27.5, check the native route and local Guard, and compile actual amd64 and arm64 agents. The image build includes all Linux Go test files.
- All Node regression tests run, including the demo and signing-boundary tests. The external approval test runs on the Ubuntu host because it needs the OpenSSL command-line tool.
- The smoke test generates a fresh 32-byte random gateway secret (64 hexadecimal characters). It masks the test secret in GitHub Actions and never uses a deployment secret. The container runs as UID 1000, with read-only root, all capabilities dropped, no-new-privileges, isolated networking and temporary state.
- The smoke test detects an exited container immediately. Each verification stage has a specific label and failure message. The negative test must return exit 1 and the expected read-only boundary error. Docker execution errors and unrelated failures do not count as success.
- Both Linux architecture headers, executable permissions, agent version, Windows PE architecture, the Windows helper hash and gzip payload, both Windows channels, artifact size limits, and unsigned candidates for all three targets are checked. Candidate manifests must match the exact verified binaries and hashes.
- HTTP checks cover gateway authentication, disabled bootstrap and runtime delivery, locked policy, inventory, demo, scheduling and PDF reports. The demo builds simulated identities only in its own separate in-memory database.
- The verified immutable image ID is carried to candidate export and publication. The actual audited lockfile is included with candidate evidence. Signing still happens independently and no signing credentials are passed into the image build.
- The protected native workflow validates the release tag and independent signing configuration before packaging. Native builds on the same tag are serialized. Linux refuses an existing output directory and Windows explicitly requires the documented PowerShell 7.4 minimum. Protected runner, approval environment and signing requirements are retained.

The external build CLI also runs the shared image verifier before candidate export. To verify an already-built image locally:

```bash
docker build --pull -t patchplan:ci .
bash scripts/ci-verify-image.sh patchplan:ci
```

This command uses an isolated disposable test container, independent of production data. The expected negative security test is reported as a successful rejection.

## Verification performed on this correction

| Check | Result |
| --- | --- |
| GitHub Actions workflow validation (actionlint 1.7.12) | Passed, including custom protected-runner label configuration |
| Shell syntax and Compose configuration (Compose 5.8.1) | Passed |
| Node 26.15.0 regression suite with real compiled agent binaries | 116 passed, 0 failed, 0 skipped |
| Node application build and local Enterprise HTTP/database smoke test | Passed, including policy export, demo and PDF tests |
| Go 1.27.5 module verification, vet and tests | Passed for Linux agent, Windows job module, Guard, signer and TUF |
| Go cross-builds | Linux amd64 and arm64 agents, Windows amd64 helper, Windows amd64 and Linux arm64 Guard/signer/TUF passed |
| Actual agent artifact inspection and unsigned candidate export | Passed for all three architecture targets |
| Python tests | 24 passed (package manager, native route, Guard policy and CI orchestration) |
| npm production dependency audit | No vulnerabilities reported for the checked lockfile |
| Tracked file and credential scan | Passed on the correction's locally staged source; remote Git history was not available |

## Remaining CI/platform validation

The validation environment did not provide a Docker daemon or a Windows host. The full hardened container boot, kernel mount checks on the actual Docker image, Trivy execution inside the image, Windows PowerShell 5.1 runtime tests, MSI/Authenticode signing, WinGet publication and real registry publication still require the appropriate GitHub runners. The negative container orchestration was exercised separately with a test double; the kernel boundary itself was covered by its existing unit tests.

A disposable GPG signing test could not initialize its agent because creating the local Unix socket was disallowed. Therefore native GPG package signing and complete DEB/RPM/APK production remain to be verified on a protected packaging worker. No signing key, deployment credential, compiled binary or local test database is distributed with this correction. No image, package or release was published during this review.
