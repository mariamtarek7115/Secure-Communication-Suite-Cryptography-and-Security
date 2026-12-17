# Introduction

<!--
OWNER: TBD
MARKING: "Research objectives" (25%): clearly defined research problem with
well-structured objectives. This chapter carries a full quarter of the grade.
TARGET: 2 to 3 pages.
-->

## Background

<!-- Why secure communication matters: data in transit and at rest, real incidents,
     the CIA triad. Keep it short and cite sources. -->

## Problem Statement

<!-- One or two paragraphs: what exactly is the problem? e.g. messages and keys must be
     protected against eavesdropping, tampering, impersonation and replay, using
     standard cryptographic primitives combined correctly. -->

## Research Objectives

<!-- Numbered, specific and verifiable. Each one should map to a section and a test.
     Suggested starting point (edit with the team):
     1. Design a modular architecture integrating symmetric, asymmetric and hash-based primitives.
     2. Provide message confidentiality using hybrid AES-256-GCM / RSA-OAEP encryption.
     3. Provide integrity, authenticity and non-repudiation using SHA-256 and RSA-PSS signatures.
     4. Prevent replay attacks using unique message identifiers and timestamps.
     5. Protect keys at rest and manage their life cycle (generation, distribution, rotation).
     6. Authenticate users securely (Argon2id passwords, HMAC-signed tokens).
     7. Secure the service in transit using HTTPS/WSS.
     8. Verify every security property through automated tests and attack simulations.
     The conclusion (chapter 7) must say which objectives were met, with evidence. -->

## Scope and Limitations

<!-- What is in scope and what is not (e.g. server-side key storage, no forward secrecy,
     demo deployment). See docs/interface_contract.md section 10. -->

## Report Organization

<!-- One sentence per chapter. -->
