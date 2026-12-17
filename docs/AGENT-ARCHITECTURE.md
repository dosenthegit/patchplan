# Agent architecture requirements

The following is the required architecture for Patchplan agent releases, independent of server release updates. A pilot alone is not proof of compliance.

## Linux

- Protected GitHub CI/CD builds the binaries, produces DEB, RPM and APK and generates a GPG signature for each agent package. Publishing to native package repositories is optional.
- Install-time configuration selects Auto, GitHub only (--github-release), or a native package repository (--package-repository URL).
- Native repository and Auto installations use the native package manager and may upgrade alongside other OS packages. Auto falls back to GitHub only after a successful check establishes that no registered trusted native source offers the package. Network, metadata, signature and dependency failures must stop the update.
- GitHub self-update verifies the new release using trusted public material from the previous release. Recovery or key rotation requires independent authorization. A local self-update command respects the selected route. Necessary missed post-update actions run at agent startup.

## Windows

- Protected GitHub CI/CD builds and signs binaries, produces the MSI and signs the MSI. Publication to a WinGet-compatible source is optional.
- WinGet installations retain the WinGet route. Manual installations use the GitHub route with MSI signature and publisher verification. Prevent automatic substitution between routes. Install and post-update actions preserve settings.

## All platforms

- Agent code and the locally enforced set of actions are immutable until an authenticated and approved replacement is installed independently. No arbitrary commands, scripts, executable blobs, release keys, source URLs or privilege changes from the Patchplan server.
- Patchplan may show installation commands and request a locally controlled update check. It cannot change the route or trust roots. Agent telemetry may show current version and route, but the GUI does not attest integrity.
- Forks, external CI such as GitLab, independent signers, external PKI and native repositories are supported by the deployment architecture. Keep source review, signing authority and server execution separated.
- Configure server address, initial credential, route and profile at install/registration. Prefer a single-use token entered through a secure prompt or secret input. Persist settings and established identity during upgrades. No support for agent versions below 2.0.158.
- Verify implementation against supported operating systems and real signed native packages before accepting a release. The requirements remain in effect even where a pilot has not yet been validated.
