# Managed service and multi-client console (stub)

*   **Author:** Filipe Oliveira
*   **Status:** Draft
*   **Date:** 2026-12-17

This document is a placeholder. It was split out of [seawall.md](seawall.md) during review, because the service changes who holds the keys to client servers and needs its own design.

## What is already decided

*   An organisation with no capable operator can have the author run the tool for it as a paid service.
*   The client chooses whether the tool runs on its own machines or on hosting the author provides.
*   The multi-client console is a separate paid product. The tool itself is Apache-2.0.
*   Each installation states what data leaves it, to whom, and with whose consent.

## What this document must settle before anything is built

*   The layout when the author hosts: where the tool runs and how it reaches client servers.
*   Separation between clients.
*   Who holds each client's write keys.
*   How a client's approver receives a fix for approval, and how that approval is authenticated.
*   Which operations the console is allowed to perform, and which stay with the client.
*   Contract terms, liability for changes made to client systems, and insurance.
*   Evidence that organisations are ready to pay for the service.
*   Plan signing and an ownership token, which were removed from the first slice as unnecessary for a tool an organisation runs on its own servers.
