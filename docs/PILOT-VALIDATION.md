# 2.2.0 pilot verification

Source pilot for isolated testing. No production trust roots or deployable agent binaries are supplied.

| Check | Result |
|---|---|
| Web asset build, Node 24 | Passed |
| Node tests with dependencies matching lock file | 100 passed, 4 skipped without Linux binary |
| Same suite with inert signing fixture | 104 passed, including digest, approval and replay tests. No executable ran from the fixture. |
| Python package-manager regression tests | 12 passed. These exercise legacy helpers, not the Go binary. |
| Server smoke without Docker | Passed. Login, persistence, retired endpoints, demo PDFs, request isolation. |
| Native packaging | DEB with synthetic payload built and inspected. No GPG signature produced. The environment denied creation of the gpg-agent socket. |
| YAML/JSON/WiX source and Bash | Parsing and shell syntax only. |

## Outstanding gates before release

1. Run the Go tests for Linux, Windows, Guard, signer and TUF with a real Go toolchain. The local executable named go was unrelated to the compiler. Run Windows PowerShell tests and the Go bridge on Windows. Do not treat source inspection as runtime verification.
2. Build the image, verify the pinned digest and signed provenance, exercise TUF refresh and expiry, and validate package signing with production-equivalent isolated test keys. RPM, APK, MSI, Windows signing, native repository publishing and live external CI/provider integrations were not exercised.
3. Exercise Managed and Restricted with actual local offer sets. Test rejection before execution, power failure during upgrade, certificate binding, changed files, rollback, restored state, startup behavior, maintenance windows and hardware-backed signing. Test Kubernetes admission, egress and secret isolation in the intended environment.
4. Approval and the external updater require separate provisioning. Existing SYSTEM/root agents can still affect the host via approved package managers. No remote attestation, per-process isolation from local administrators, automatic key enrollment, hosted provider adapters or automatic distribution approval is claimed.
