# Agent enrollment

**Current candidate:** see [3.0.0 implementation and verification](3.0-IMPLEMENTATION.md) for updated Guard provisioning, removal, credential rotation and outstanding acceptance tests.

For server 3.0.0 follow [Server security and enrollment](SERVER-SECURITY.md#enrollment) for the shortened workflow and optional DNS certificate matching. The commands below remain the fingerprint-based fallback.

In Agent status, select Manage token for the registered host. The dialog now shows certificate preparation commands before issuing the one-time code.

## Windows

Provision a client authentication certificate from the device CA trusted by the HTTPS gateway (for example via AD CS auto-enrollment/GPO). Windows Update and system WinGet use LocalMachine/My; per-user WinGet uses CurrentUser/My. The private key must be accessible to the scheduled task identity. Run the displayed preparation command on the host. Verify the selected certificate through a trusted administration channel and paste the SHA-256 result into Patchplan. Apply and run the displayed installation command from an independently verified local agent package. Enter the enrollment code at the secure prompt. The installer selects a unique currently valid client-authentication certificate with a private key. If multiple candidates exist, specify the approved certificate with -CertificateThumbprint.

## Linux

Provision the client certificate and private key using the organization PKI/deployment tool. Run the displayed OpenSSL command with the actual certificate path, paste the result into Patchplan, and follow the installation command using the actual certificate/key paths. Keep the key root-owned and owner-only.

## Security and limitations

No new CA or certificate issuance service is introduced. Existing mTLS gateway validation, host/channel binding, five-minute one-time codes, TUF and local command restrictions are unchanged. No executable bootstrap is downloaded from the Patchplan server. Existing certificate-bound agents retain their identity. Re-enroll devices without a certificate binding before use. Automatic certificate issuance, renewal, pending approval and bulk enrollment are not implemented by this change; use the existing trusted PKI tooling.
