# 05 · Provenance & attestation — prove the source

> **For Cordon 0.7.0.** Using another version? Open the tutorials at its tag: `https://github.com/cordonscan/cordon/tree/v<version>/tutorials`. `cordon-scanner --help` prints the link for the version you have installed.

<!-- card
level: Advanced
needs: The scanner installed (tutorial 01)
needs: Network access for --online
learned: Check that a package was built from the source it names
learned: Tell 'checked and failed' from 'could not check'
learned: Use Cordon's own verifier offline
-->

An attestation is a **signed receipt** a build system produces at publish time:
*"this exact file was built by github.com/acme/lib, at this commit, by its CI."*

```
  ┌─ 05 · PROVENANCE & ATTESTATION — PROVE THE SOURCE ───┐
  │ cordon-scanner scan . --online                       │
  └──────────────────────────────────────────────────────┘
```

## The attack it stops

```
  ┌─ THE STOLEN-TOKEN ATTACK ───────────────────────────────────────────────────────┐
  │ ┌─ WHAT THE ATTACKER DOES ────────────────────────────────────────────────────┐ │
  │ │ steals a publish token and uploads a malicious version that STILL names     │ │
  │ │ the honest repository (github.com/acme/lib) in its metadata                 │ │
  │ └─────────────────────────────────────────────────────────────────────────────┘ │
  │ ┌─ A PRESENCE CHECK ONLY ────┐  ┌─ FULL VERIFICATION ─────────────────────────┐ │
  │ │ "does it carry a receipt?" │  │ "is the receipt real, AND does the signer's │ │
  │ │                            │  │ identity match the repository it claims?"   │ │
  │ │ an attacker can attach one │  │ the attacker CANNOT forge this              │ │
  │ └────────────────────────────┘  └─────────────────────────────────────────────┘ │
  └─────────────────────────────────────────────────────────────────────────────────┘
```

## Offline vs --online

```
   OFFLINE  (always)                       --online
   ─────────────────                       ────────
   sees an attestation is PRESENT          VERIFIES the sigstore bundle:
   (npm dist.attestations,                   • Fulcio  certificate + CT timestamp
    PyPI PEP 740)                            • Rekor   inclusion proof + checkpoint
   flags a suspicious ABSENCE               • DSSE    signature over the pinned digest
   POLICY.PROVENANCE.UNVERIFIED             • identity = the DECLARED source repo
```

## The verification path

```
  ┌─ A DEPENDENCY THAT ADVERTISES AN ATTESTATION ────────────────────────────────────────────┐
  │ ┌─ 1  FETCH ───────────────────────────────────────────────────────────────────────────┐ │
  │ │ the sigstore bundle the registry points at (host-allowlisted)                        │ │
  │ └──────────────────────────────────────────────────────────────────────────────────────┘ │
  │ ┌─ 2  VERIFY ──────────────────────────────────────────────────────────────────────────┐ │
  │ │ bundle, digest = the LOCKFILE's pinned hash, identity = the declared repository      │ │
  │ │ (a registry swap shows up here, as a failure)                                        │ │
  │ └──────────────────────────────────────────────────────────────────────────────────────┘ │
  │ ┌─ VERIFIED ───┐  ┌─ INVALID ──────────────────────┐  ┌─ UNVERIFIABLE ─────────────────┐ │
  │ │ no finding   │  │ VULNERABLE.PROVENANCE.INVALID  │  │ POLICY.PROVENANCE.UNVERIFIED   │ │
  │ │              │  │ critical                       │  │ low                            │ │
  │ │              │  │ signature or identity rejected │  │ no digest, or no usable bundle │ │
  │ └──────────────┘  └────────────────────────────────┘  └────────────────────────────────┘ │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

## "Checked and failed" ≠ "could not check"

```
  ┌─ WHAT TO DO WITH EACH RESULT ───────────────────────────────────────────────────────────┐
  │ ┌─ INVALID ────────────────┐  ┌─ UNVERIFIABLE ────────────────────────────────────────┐ │
  │ │ act on it: the signature │  │ pin the digest, or accept that provenance is asserted │ │
  │ │ or the identity is wrong │  │ rather than proven; never a false pass, never a crash │ │
  │ └──────────────────────────┘  └───────────────────────────────────────────────────────┘ │
  └─────────────────────────────────────────────────────────────────────────────────────────┘
```

## Cordon's own verifier

```
  ┌─ CORDON'S OWN VERIFIER ──────────────────────────────────────────────────────┐
  │ The Fulcio + Rekor + DSSE checks are Cordon's own code, against a trust root │
  │ it pins -- no third-party crypto, nothing to install. The bundle is fetched  │
  │ from the registry, which is why the check is --online only.                  │
  └──────────────────────────────────────────────────────────────────────────────┘
```

Next: **[06 · Secrets, credentials and exfiltration](06-secrets-and-exfiltration.md)**.
