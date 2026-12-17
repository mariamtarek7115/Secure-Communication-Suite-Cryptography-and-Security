# Research Methodology

<!--
OWNER: Mariam Tarek
MARKING: "Research methodology" (25%). Top grade: clear and relevant methodology with
COMPLETE IMPLEMENTATION. Describe how the work was done and why each method was chosen,
and show that each step was actually carried out (point to evidence: tests, PRs, results).
TARGET: 3 to 4 pages.
-->

## Research Approach

<!-- Overall approach: design-and-build (design science) with iterative development
     in four phases, matching the project specification. -->

## Development Process

<!-- Phases 1 to 4 and their deliverables; team roles; Git with feature branches and
     pull requests; code reviews; regular meetings; contract-first design
     (interface contract agreed Dec 7 so modules were built in parallel). -->

## Security Design Method

<!-- Security objectives → threat model → control chosen for each threat → test that
     proves the control works. Show the chain for a few threats. -->

## Algorithm Selection Criteria

<!-- Criteria: standardized (NIST/IETF), current recommendations, library support,
     performance. Resulting choices: AES-256-GCM, RSA-2048 OAEP/PSS, SHA-256,
     HKDF, Argon2id, scrypt/PBKDF2, TLS. Why a vetted library (PyCryptodome) instead of
     implementing primitives from scratch. -->

## Implementation Approach

<!-- Layered architecture, shared schemas and exceptions, pure crypto functions,
     verify-before-decrypt pipeline. -->

## Verification and Testing Strategy

<!-- Unit tests per module; negative testing (attacks must fail); boundary-value tests;
     test doubles for modules still in development; end-to-end tests; attack simulations
     (tampering, impersonation, replay, downgrade); traffic capture to confirm encryption
     on the wire. -->

## Evaluation Metrics

<!-- Correctness (tests passing), security (all simulated attacks detected, by the
     intended check), performance (RSA vs AES timings, message throughput). -->

## Tools and Environment

<!-- Python 3.12, PyCryptodome, FastAPI, SQLite, React, pytest, Git/GitHub,
     Wireshark, VS Code. -->
