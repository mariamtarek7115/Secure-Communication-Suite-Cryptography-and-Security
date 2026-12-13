# System Architecture

<!--
OWNER: Mariam Tarek
SOURCE: docs/architecture.md (rewrite as report prose, not bullet points).
PHASE QUESTIONS ANSWERED HERE:
  - Phase 1 Q1: What are the key components of the Secure Communication Suite?
  - Phase 1 Q3: What are the main functions of each module in the suite?
  - Phase 4 Q1: How are the different modules integrated into the suite?
FIGURES: export the Mermaid diagrams from docs/architecture.md as PNG into figures/.
TARGET: 4 to 5 pages.
-->

## Architectural Overview

## Security Objectives

## Layered Architecture

## Components and Responsibilities

## Data Flows

### User Registration and Login

### Sending a Message

### Receiving a Message

## Data Protection in Transit and at Rest

<!-- Must state the trust model explicitly (sections 5.2 and 5.6 refer to it): the server
     performs all encryption and decryption and holds users' unlocked private keys during
     a session, so messages are encrypted in transit and at rest, NOT end-to-end.
     Source: docs/architecture.md section 5, "Trust model: a trusted server". -->

## Threat Model

## Technology Stack

## Design Decisions and Limitations
