# Changelog

## 3.0.0 — development candidate

- Correct the Enterprise CI/CD gateway secret and image verification, restore isolated demo enrollment, and test exact image artifacts before publication. See [CI/CD verification](docs/CI-CD.md).

- Enterprise-only deployment with mandatory gateway authentication and certificate-bound agent registration.
Based on the supplied 2.2.2 server-security source archive. Not a stable baseline or a published release.

- Unified active agent/server release metadata at 3.0.0. Keep Inventory as the default; explicit local Managed/Restricted profiles, bulk patch and reboot permissions.
- Add independent local Guard provisioning and release-pin refresh for Linux and Windows machine channels. Retain the approved window, device identity, permission flags, approval key and replay state across upgrades.
- Add fixed local result codes, persist protected diagnostics before result acknowledgement and show configured agent and Guard state in the console. Block maintenance offers when fresh authenticated permissions explicitly deny them.
- Remove executable signing exports and release downloads from the HTTP boundary. Signers reconstruct the exact requested candidate from a separately reviewed local build.
- Add local, channel-scoped uninstall tools that refuse busy or unresolved work and retain independent trust/anti-rollback state.
- Build separately signed trust provisioning tools through the native package workflow. Update local native controllers and CI checks.
- Reject enrollment during unresolved maintenance, invalidate credentials upon revocation and treat running work as unconfirmed rather than stopped. Invalidate pending enrollment codes in database restores.
- Add policy, signing-boundary, scheduling, re-registration and version regression tests. Update deployment guides and explicit verification gates.


Existing deployment templates, native package definitions, security mechanisms, reporting, integrations and licenses are retained. For test results, deployment steps, remaining platform checks and limitations see [3.0.0 implementation](docs/3.0-IMPLEMENTATION.md).
