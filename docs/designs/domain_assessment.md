# Domain assessment

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revised after the owner's decisions of 2026-12-18
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs domain assessment for Seawall. These pieces of it are built. Record version 3: the `evidence` crate and `scripts/verify_chain.py` accept its kinds and states ("Record"). A first part of the library `crates/domain`: the address policy, the line reader, the DNS resolver, the messages of the lookup socket except `proof_file`, the reading of the answers of the CT services and of the address registries, the rules of the DNS proof, the address and the content rule of the file proof, the proof state of a domain folded from the record, the signed state of a domain with its form and its signature check ("Signed domain decisions"), the probe allowlist with its rendering, its reading and the search for decisions that are not installed ("The probe (part two)"), the messages between the gateway and the probe ("Probe protocol (part two)"), run ids, the reasons that these parts name, the class of an address, the hosts of a domain folded from the record, the rules that judge mail and DNS settings from DNS answers ("Outside checks"), and the built-in provider list, registry tables and root hints ("Host classes and the provider list"). No program uses the allowlist, the probe messages or the file proof yet. The HTTPS client `crates/https` and the tool `seawall-data providers`, which writes the provider list. The lookup service `seawall-lookupd` with every operation except `proof_file`, its unit and its user ("The lookup service"). In the gateway, the `[[domain]]` tables of the scope file ("Scope file"), the client of the lookup socket and the argument `--lookup-socket`. The gateway's SSH client, which the target reads use, and whose line-by-line output nothing uses yet ("Reuse"). The gateway operations `domain_add` and `domain_prove` for the DNS proof, and `domain_daily` with the proof check of every domain, its waiting place, its stop and its recovery at start ("Runs", "Gateway operations"). The operation `discover`, which checks the proof of one domain, runs the ten passive checks and searches for the hosts of the domain, and the commands `seawall discover` and `seawall domain hosts` ("Passive runs (part one)", "Command line"). In `crates/checks`, the loader of the outside check files with the ten passive checks, the host labels and the DKIM selectors, and the state of a result and of a check line ("Outside checks"). The gateway uses all of them. The test hooks that these parts need ("Test hooks"). The stages `lookup` and `discovery` of the test range, with their containers, the stub of the certificate-transparency services and the address registries, and the suite `domain` of the range test. The case `discovery-run` checks three domains and looks for their hosts with `seawall discover` ("Test range for domain assessment"). The form of the nuclei template set, its loader in `crates/checks` and the maintainer command `seawall-data nuclei-templates` ("Nuclei in the probe (part two)"). The set holds no template yet, and only that command reads it. The command `seawall probe key`, which makes the key pair for the gateway's connection to the probe ("Reuse", "The probe key writer"). No program uses the key yet. No command of `seawall` sends `domain_add`, `domain_prove` or `domain_daily` yet, and the rest of this document is not built yet. The base design is [seawall.md](seawall.md). It checks Linux servers from the inside through the helper, applies reversible fixes after approval and writes every action to a record.

Domain assessment takes a domain name as input. It comes in two parts:

*   **Part one** runs on the tool's machine and sends nothing to the operator's hosts except DNS queries. Seawall proves that the operator controls the domain, records a signed authorisation, finds the names and addresses under the domain from certificate-transparency logs and DNS, and checks the domain's mail and DNS settings from DNS answers.
*   **Part two** adds a probe: a program on a separate machine outside the operator's network. The probe runs light checks against the hosts that an approver confirmed: first checks written in Seawall's own code, then nuclei with a reviewed template set, held to the run's confirmed addresses. The approver's decisions reach the probe in an allowlist that the operator installs on the probe machine, so the gateway cannot widen them.

Every finding of domain assessment gets a guidance card: what was seen, what to change, what can break and how the retest checks it. One daily timer re-runs the passive checks and then the active checks. Every step goes to the same record as the base design.

Domain assessment contains no AI and runs no attack agent. "Seam for an attack sandbox" says where a later design adds one.

A statement marked "(assumption An)" is a choice this design makes, or an outside fact it has not checked, without a run or an owner decision behind it. "Assumptions" in the implementation plan lists A1 to A17 with the run or the person that settles each one.

Domain assessment builds on two other designs. The base design is [seawall.md](seawall.md). The check library ([check_library.md](check_library.md)) turns the helper into a Rust program (`crates/helper`, with the shared crate `crates/protocol`), widens the inside check files and brings record version 2.

## Vocabulary

### Terms from the base design

*   **Gateway:** the service `seawall-gatewayd`. It holds the scope file and the read key, runs checks and is the only writer of the record.
*   **Helper:** the program `seawall-helper` on each target, a Rust binary from the check library. It is the only thing the tool's SSH accounts can run there.
*   **Executor:** the service that holds the write key and applies fixes. Domain assessment does not change it.
*   **Record:** the append-only log of everything the tool intended and did. Each line is one JSON object with the keys `v`, `installation`, `seq`, `time`, `corr`, `kind`, `component`, `target`, `action`, `inputs`, `outputs`, `state` and `prev`.
*   **Kind:** what a record line records: `check`, `intent`, `outcome`, `refusal`, `approval`, `placed`, `removed` or `control`, from version 2 (check library) `run`, `read`, `exception` and `data_import`, and from version 3 `proof` and `discovery`.
*   **Fingerprint:** the SHA-256 that links one record line to the next.
*   **Check states:** `finding` (the weakness is there), `clean` (it is not), `not_checked` (the check did not run on this target) and `check_failed` (it did not finish).
*   **Check file:** one TOML file that says how to detect a weakness. The base design's files are inside check files.
*   **Fix card** and **human-only class:** a reversible fix shown to an approver, and the class of check whose fix only a person makes.
*   **Step type:** one kind of reversible change that the helper applies, such as setting one sshd option. A fix card is made of steps.
*   **Read key:** the SSH key of the account `seawall-read` on targets, held by the gateway.
*   **Stop state:** set by `seawall stop` and cleared by `seawall resume`. While it is set, the gateway starts no new action.
*   **Operator** and **approver:** the two roles, as Unix groups on the tool's machine. An approver can run every operation. An operator cannot approve.
*   **Check library:** the designs that widen the inside check files, make the helper a Rust program and bring record version 2. Domain assessment builds on it.
*   **Models and local operation:** the design that adds local models that draft check files for a person to review, and record version 4.

### Terms of domain assessment

*   **Domain:** a DNS name that the operator enters, such as `example.org`.
*   **Ownership proof:** a check that the operator controls the domain, by a DNS TXT record (part one) or by a file on one web host (part two). A proof result is `proved` or `not_proved`. The DNS proof is `proved` only when every authoritative name server of the domain gives the token. A domain is **lapsed** when a `not_proved` result comes at least one hour after the earliest `not_proved` since its latest `proved` result, or since its token ("Ownership proof"). Lapsed is computed from the record, not stored.
*   **Authorisation:** a document signed by a person with authority over the domain's systems, which allows the active checks. Seawall records its SHA-256 and its terms. It does not store the document and does not judge whether it is valid in law.
*   **Host:** a DNS name under a domain, with the addresses it resolves to.
*   **Declared range:** an address range that the operator writes in the scope file as theirs.
*   **Third-party address:** an address that Seawall's provider list assigns to a cloud, CDN or SaaS provider, or any address of a host whose name points by CNAME to a name under a provider suffix.
*   **Session:** one SSH session from the gateway to the probe, for one host and at most 4 of its addresses.
*   **Run:** one job of the gateway: a **passive run** (discovery and the passive checks of part one) or an **active run** (the checks of the probe in part two). A run has a run id, an `intent` line, the lines of its results and an `outcome` line.
*   **Outside check:** a check file whose input is an observation made from outside the network, through `seawall-lookupd` (passive) or by the probe (active).
*   **Exploit payload:** data sent through a flaw to run code, read data or change state on a target. Seawall never sends one.
*   **Flaw-trigger request:** a request whose only purpose is to make a known flaw show itself in the answer, without running code or changing state, such as a crafted request of a CVE template. Seawall's own checks send none. A nuclei template that sends one enters the set only after a separate review of that template (Q5).
*   **Overdue:** a mark that `seawall status` computes, without a record line, for a pair of target and check whose latest line is more than 26 hours old while its domain is in scope.
*   **Guidance card:** what a person changes outside Seawall to close an outside finding, such as a DNS record. It is the human-only class of the base design, applied to outside checks.
*   **Lookup service:** the program `seawall-lookupd` on the tool's machine. It sends the DNS, CT and RDAP queries and the proof-file fetch, parses the answers, and hands checked results to the gateway. It holds no key and cannot read the record.
*   **Probe:** the program `seawall-probe` on a machine outside the operator's network (part two). It runs the active checks of one host per SSH session, with up to `parallel_hosts` sessions at once.
*   **Port exception:** an approver's record that a port of a host is meant to be open, so `seawall status` shows it as excepted, not as a finding.
*   **Confirmed host:** a host whose addresses an approver confirmed for active checks, one by one or through a declared range.
*   **Domain state:** the whole set of an approver's standing decisions for one domain: the authorisation, the confirmed hosts and ranges, the overrides and the port exceptions, as text that an approver signs with their approver key of the check library ("Signed domain decisions"). Each decision makes a new state with the next `seq`.
*   **Probe allowlist:** the file `/etc/seawall-probe/allowlist.toml` on the probe machine. For each domain it carries the latest signed domain state: the confirmed hosts and addresses, the ranges confirmed as a whole, the overrides with their reasons, the authorisation's SHA-256 and expiry, the probe's authorised addresses, the proof method and token, and for a file proof the one proved host. The operator installs it. The probe verifies each domain's signature and refuses everything that a valid signed state does not list.
*   **Domain range:** the containers that the range tests of domain assessment run against.

## The Problem

The base design judges exposure from inside a server. An attacker sees the organisation from outside. Three gaps remain after the base design:

1.  **The operator does not know every name and address under the domain.** Certificates, old DNS records and forgotten subdomains show hosts that the base design's scope file does not list. An automated attacker finds them in public certificate-transparency logs.
2.  **Many exposed services run on hosts without the helper.** A web server at a hosting company, a mail service or a DNS zone cannot run the helper. The base design says nothing about them.
3.  **A scan from outside can be pointed at systems the operator does not own, with no step that stops it.** A name under the operator's domain can point at a CDN, a SaaS platform or a shared web host. Testing those addresses tests another organisation's systems, and in many countries that is a crime without that organisation's permission (assumption A10, settled by the lawyer's review of Q3).

Part one addresses gap 1 and the DNS part of gap 2. Part two addresses the rest of gap 2, with nuclei in part two for admin pages, default pages and product versions. Gap 3 is a safety requirement for part two: no host is tested before ownership is proved, the authorisation is recorded and an approver confirms the addresses, and the probe itself checks these decisions.

## Goals

The claims below cover check traffic, the traffic of the active checks toward targets. The proof, address and name lookups that a check needs go to other destinations, which "Outbound traffic" lists row by row: root and top-level DNS servers, the domain's authoritative DNS servers, the DNS servers of the names in its SPF records, often those of a third party, the proof file at the address under test, and the address echo services of `egress.toml`. The capture tests of part two allow exactly the rows of that table.

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| G1 Prove before testing (part two) | No check traffic of a probe session reaches a host of a domain whose proof the probe has not found itself in the current run, or whose authorisation in the probe allowlist has expired. | The gateway checks the proof and the authorisation before each run. The probe checks the DNS proof, or fetches the proof file, before the first check traffic of each session, and checks the expiry in its allowlist. | A proof shows control of DNS or of a web root. It does not show that the operator owns the addresses a name resolves to. DNSSEC is not validated. The proof found at a session's start holds for that session, up to its time limit. |
| G2 Stay off third parties (part two) | No check traffic of a probe session reaches an address that the probe allowlist does not confirm, a reserved address, an address in the provider list without an override in the allowlist, or a confirmed address that the host's name no longer resolves to. | The gateway sends only addresses that are confirmed and resolve now ("Planning an active run"). The probe connects only to addresses, never to names, and checks each address against the allowlist, the reserved blocks and the provider list before each connect. Nuclei  reaches the network only through the probe's proxy, which applies the same check. | The provider list covers only providers that publish their ranges. An unknown provider's address is tested only if an approver confirms it. The probe sees the provider ranges, not the CNAME part of the third-party rule: the gateway never puts a CNAME-classed address in a request or the allowlist without an override, but a compromised gateway can send one that lies in a confirmed range. |
| G3 Discover (part one) | Seawall lists the hosts under a DNS-proved domain that certificate transparency and DNS show, and records when a limit cut the list. | The CT search service crt.sh, and Cert Spotter when the operator turned it on (Q12), DNS queries for each name found and for a fixed list of 50 labels, a wildcard test. | A host with no logged certificate and no listed label stays unknown. |
| G4 Mail and DNS from DNS answers (part one) | Seawall reports SPF, DMARC, DKIM key, MTA-STS record and CAA weaknesses, CNAMEs whose target name does not exist, and a spoofing-risk level, for each DNS-proved domain. | DNS queries through `seawall-lookupd`, evaluated by the outside check files. | DKIM is checked only at known selectors. A CNAME to a name that exists but is unclaimed at its provider is not found in part one ("Coverage outside the own-code checks, and where it lands"). |
| G5 Check from outside (part two) | Seawall reports exposed ports from a fixed list, SSH password methods, old TLS versions, weak TLS cipher suites, certificate faults, missing HTTP security headers, a fixed list of exposed files on every open HTTP and HTTPS port, missing STARTTLS on mail ports, open zone transfers and a missing MTA-STS policy, on confirmed hosts. exposed admin login pages, default pages and product versions. | The probe's own Rust code, one host per SSH session. Nuclei with a reviewed template set, held to the session's addresses. | Light checks only: no login attempt, no exploit payload, no flaw-trigger request, no fuzzing. Flaw-trigger templates wait for a separate review of each. |
| G6 Bounded and stoppable (part two) | For each address, the probe stays within the new connections a second, the open connections, the requests a second and the time that its limits file allows. It runs at most `parallel_hosts` sessions at once, never two that share an address, and keeps all sessions together under the file's total rate. No new connection to a target leaves the probe more than 5 seconds after `seawall stop`, when the path between gateway and probe works. When it does not, the probe stops within 15 seconds. | Limits in the probe's own code, a slot for each session with its share of the total rate, a lock for each address, and the proxy for nuclei. Stop closes every open probe session, and each session ends on end of input. A stop file on the probe and a time limit for each session. sshd keepalives on the probe account. | A limit protects the target from Seawall only. It does not protect a fragile service that fails at low load. |
| G7 Guidance and retest | Every outside finding gets a guidance card. One daily chain runs the passive checks and then the active checks, and a finding closes when its check gives `clean`. A check that did not run on a day shows as `overdue`, never as current. | Outside check files carry their guidance. The timer `seawall-daily.timer` and the gateway's daily chain ("Runs"). | No new step type. DNS, web-server and mail changes stay with a person. |
| G8 One record | Every proof, authorisation, confirmation, run, result, refusal and stop is a line in the base design's record, written as each check of a host ends. | Record format version 3. | As in the base design, edits show only against a fingerprint kept off the machine. |

**Design size:** one operator, one probe, up to 5 domains, 200 confirmed hosts with at most 400 addresses in all, and at most 10 confirmed hosts on one address (assumption A1). At that size a daily active run ends in under one hour, by the bound of "Capacity" (Q9, assumption A9, measured on the domain range).

## Non-Goals

*   No AI attack agent. A later design adds them.
*   No login attempt of any kind, no guessed or default password, no exploit payload, no fuzzing and no denial-of-service test. "Terms of domain assessment" defines an exploit payload and a flaw-trigger request.
*   No exploit payload ever. No nuclei template that sends a flaw-trigger request, until a separate review admits that template (Q5). Nuclei comes, after Seawall's own checks.
*   No coverage dropped without a place: "Coverage outside the own-code checks, and where it lands" names where each deferred part goes.
*   No mapping of an outside finding to an inside fix card. An outside finding gets a guidance card. The card names a related inside check when one exists.
*   No new step type, and no change by Seawall to DNS, a web server, a mail service or a provider's settings.
*   No UDP port scan and no scan of a whole address range. Active checks go to confirmed addresses and a fixed port list.
*   No code scanning, apart from a fixed list of exposed file paths (Q7).
*   No managed probe. The probe runs on a machine the operator controls.
*   No result of domain assessment on the page of `seawall web`.
*   No legal advice. Seawall records the authorisation. It does not judge it.

## What the tool claims

A clean result for a host means: from the probe's address, at this time, with these recorded checks and limits, the probe saw none of the weaknesses that the run's check files describe. It does not mean that the host is secure, and it says nothing about a host that was not confirmed.

A clean passive result for a domain means: at this time, the DNS answers that the tool's machine received showed none of the weaknesses that the passive check files describe.

A proved domain means: at the recorded time, every authoritative name server of the domain gave the token, or the file on the named host held it. It does not mean that the operator owns every address under the domain.

## Open Questions

The owner decided Q1 to Q11 and the check of the probe's address on 2026-12-18, and Q12 on 2026-12-25. The design below follows each decision. No question remains open.

*   **Q1. Scope of active checks.** Decided: an approver confirms each host, and can confirm a declared address range in one step, which covers every current and future address of the domain's hosts inside it. A third-party address needs an override with a reason.
*   **Q2. Where the probe runs.** Decided: on a separate machine outside the operator's network. A probe on the tool's machine is in "Future Improvements".
*   **Q3. Legal review.** Decided: a lawyer reviews `docs/authorisation.md` and the section "Legal limits". The active checks do not ship until the owner commits the lawyer's sign-off as `docs/legal-review.md`.
*   **Q4. Countries.** Decided: no country rule. The authorisation names the countries, and Seawall records them.
*   **Q5. CVE checks.** Decided: no template that sends a flaw-trigger request, until a separate review admits it, and never an exploit payload. The owner's addition of 2026-12-18 adds nuclei with a reviewed template set, so CVE templates that only read a version can enter that set through the normal review.
*   **Q6. Proof lifetime.** Decided: the proof is checked before each active run and once a day.
*   **Q7. Exposed files.** Decided: a fixed list of paths only, given in "Outside checks". No scan of JavaScript for keys.
*   **Q8. Provider list.** Decided: `seawall-data providers` rebuilds the list before each release, and the list ships in the binaries. Active runs are refused once the list is older than 90 days.
*   **Q9. Daily active checks of every confirmed host.** Decided: every confirmed host is checked each day. The probe runs up to `parallel_hosts` sessions at once (10 by default, at most 20) under a total rate for all sessions, on top of the limits for each address. The port sweep uses a short connect timeout, and the deep checks run only on ports that answered it, so a port that stays closed costs one short connect and no deep check. The target is under one hour for the design size in the worst case, which "Capacity" bounds. A run on the domain range measures the time and the traffic and records both (assumption A9).
*   **Q10. Parsing data from the internet.** Decided: the DNS, CT and RDAP queries of the tool's machine and the fetch of a proof file, with the parsing of their answers, run in `seawall-lookupd`, a separate process with its own user and a sandboxed systemd unit. It holds no key and cannot read the record. It hands validated, size-limited results to the gateway, which checks them again against the same closed schema. See "The lookup service".
*   **Q11. Remote-access ports as findings.** Decided: an open SSH, RDP or VNC port, and every other port of role `finding` in `ports.toml`, is a finding by default. An approver can record an exception for a port that is meant to be open on a host. The exception is an `approval` line with action `port_exception`, and `seawall status` shows the port as excepted, not as a finding. See "Port exceptions".
*   **Q12. Cert Spotter without an account.** Decided: a certificate search asks Cert Spotter only when the operator turned it on, with the argument `--certspotter` of `seawall-lookupd`. The reason is the vendor's own words: 'You can make a limited number of "List Issuances for a Domain" queries per hour without an account, for personal or evaluation purposes' (https://sslmate.com/ct_search_api/, read on 2026-12-25). So the operator decides whether their use fits. The cost is accepted: crt.sh alone is often not available (assumption A4). See "The lookup service".
*   **The probe's address.** Decided: before each run, and every 15 minutes during a run, the probe finds its own public address by two independent methods from a configured list, and refuses the run when the result is not an address that the authorisation names. See "The probe's own address".

## Critical User Journeys (CUJs)

CUJ 1 to CUJ 5 belong to part one, CUJ 6 to CUJ 9 to part two. "Verification Plan" maps each to a test script.

### CUJ 1: Add a domain and prove ownership

*   **Given**: An installation of the base design. An operator who controls the DNS of `example.org`. A `[[domain]]` table for `example.org` in the scope file.
*   **When**: The operator runs `seawall domain add example.org`. Seawall prints a TXT record. The operator adds it to the zone and runs `seawall domain prove example.org`.
*   **Then**: The gateway asks `seawall-lookupd`, which finds the domain's authoritative servers by following referrals from the root servers and asks each one for the TXT record. When every name server gives the token, the record gets a `proof` line with state `proved`. Otherwise the line has state `not_proved` and names the servers that did not give it. Only DNS queries left the tool's machine.

### CUJ 2: Record the authorisation

*   **Given**: A proved domain. A document signed by a person with authority over the domain's systems.
*   **When**: An approver runs `seawall domain authorise example.org --document <file> --signed-by <text> --expires <date> --countries <codes> [--probe-address <address>]...`. The flag can be given twice, once for an IPv4 and once for an IPv6 address. It is needed before the first active run, so an approver who records the authorisation before the probe exists adds it later with a new authorisation.
*   **Then**: The command line computes the document's SHA-256, prints the domain's new state, asks for the passphrase of the approver's key, and signs the state. The gateway checks the signature and writes an `approval` line with action `authorise`, the SHA-256, the terms, the declared ranges of the scope file, the state and the signature. The document stays with the organisation. An operator who runs the same command gets `not_allowed`.

### CUJ 3: Discover hosts

*   **Given**: A proved domain.
*   **When**: The operator runs `seawall discover example.org --wait`.
*   **Then**: The gateway asks `seawall-lookupd`, which queries crt.sh, and Cert Spotter when the operator turned it on, resolves each name found and the 50 listed labels, and looks up the reverse name and the network owner of each new address in DNS and RDAP. It writes one `discovery` line for each host that is new or changed, with its addresses and the class of each address. `seawall domain hosts example.org` lists them. Only DNS queries reached the domain's own servers.

### CUJ 4: A mail finding

*   **Given**: A proved domain whose DMARC record has `p=none`.
*   **When**: The passive run writes `dmarc-weak` as a finding, and the operator runs `seawall guidance example.org dmarc-weak`.
*   **Then**: Seawall prints the guidance card: the record seen, a suggested record, what can break and how the retest checks the change. The daily passive run re-runs the check, and the record shows `clean` once the DNS record has `p=quarantine` or `p=reject`.

### CUJ 5: The proof disappears

*   **Given**: A proved domain with open findings.
*   **When**: The TXT record is removed, and every proof check gives `not_proved`, the last one at least one hour after the first.
*   **Then**: `seawall status` shows the domain as lapsed and its outside findings as stale with the reason `proof_lapsed`. Passive and active runs of the domain are refused with `proof_lapsed`, each with a `refusal` line. A new `proved` result ends the lapse.

### CUJ 6: Confirm hosts and run the active checks

*   **Given**: Discovered hosts, an unexpired authorisation, a probe that passed `seawall probe check`.
*   **When**: An approver runs `seawall domain confirm example.org www.example.org mail.example.org`, or `seawall domain confirm example.org --range 192.0.2.0/28` for a declared range. The operator runs `seawall probe allowlist`, installs the printed file on the probe machine and runs `seawall assess example.org --wait`.
*   **Then**: The gateway checks the proof, the authorisation and the probe, resolves each confirmed host through `seawall-lookupd`, and opens one SSH session to the probe for each confirmed host and its confirmed addresses that resolve now, up to `parallel_hosts` sessions at once. In each session the probe checks its allowlist, its own public address and the proof, runs the active checks within its limits and reports each check as it ends. The gateway writes each `check` line when it arrives, and an `outcome` line with state `completed` at the end.

### CUJ 7: Stop a run

*   **Given**: An active run in progress.
*   **When**: The operator runs `seawall stop`.
*   **Then**: The gateway sets the stop state, starts no further session and closes the open ones. Each probe session sees the end of its input and ends its connections. Within 5 seconds no new connection leaves the probe for a target. The record gets `not_checked` lines with the reason `stopped` for the checks that did not report, and an `outcome` line with state `stopped`. No run starts until an approver runs `seawall resume`.

### CUJ 8: An outside finding on a server that runs the helper

*   **Given**: A confirmed host `vpn.example.org` whose name is the `host` of the target `vpn` in the scope file. The probe finds SSH password login offered on port 22.
*   **When**: The operator runs `seawall guidance example.org/vpn.example.org ssh-auth-methods`.
*   **Then**: Seawall prints a guidance card that names the related inside check `ssh-password-login` and the target `vpn`, and says to run `seawall check --target vpn`. The inside check, if it finds the weakness, gives the base design's fix card. The next daily active run closes the outside finding once password login is off.

### CUJ 9: The probe refuses what the allowlist does not hold

*   **Given**: A probe with an installed allowlist. A gateway that is compromised, or a mistake in the gateway.
*   **When**: The probe receives a session request for an address that no approver confirmed, a third-party address without an override, or a domain whose authorisation has expired. Or the operator installed an allowlist whose section for the domain has no signature, was changed after it was signed, or is older than one the probe has seen.
*   **Then**: The probe answers `refused` with the reason and sends no packet to any address of the request. The gateway writes a `refusal` line, and a `not_checked` line with the refusal reason for each check of the request.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Shape of domain assessment | Two parts. Part one: proof, authorisation, passive discovery, DNS mail checks, from the tool's machine. Part two: the probe and the active checks | Owner, 2026-12-18 |
| Input | A domain name in the scope file, with optional declared address ranges | Owner |
| Ownership proof | DNS TXT record for the whole domain (part one), or a file on one web host for that host only (part two). Checked before each active run and once a day | Owner (methods, Q6) |
| How the tool's machine resolves | A resolver in `seawall-lookupd` that follows referrals from the root servers with fixed acceptance rules, not the system resolver, so split DNS inside the network does not change the answer | This draft |
| Authorisation | The SHA-256 of a signed document, its signer, expiry, countries, declared ranges and the probe's public addresses, recorded by an approver. Required for every active run | Owner (written authorisation, Q4). This draft (form) |
| Active scope | Confirmed hosts, one by one or by declared range. Third-party addresses need an override with a reason. A run tests only the confirmed addresses that the host's name resolves to at the run's start: approvers widen the set, DNS only narrows it | Owner (Q1). This draft (narrowing rule) |
| Where the approver's decisions are enforced | In the gateway, and again in the probe from the allowlist that the operator installs. The probe refuses only the domains whose installed decisions differ from the record | Owner, 2026-12-18. This draft (per-domain refusal) |
| Signed approvals | Every approver decision is a domain state signed with the approver's key of the check library, namespace `seawall-domain`. The gateway refuses an unsigned approval, and the probe verifies each domain's signature against its own root-owned approvers file and refuses an unsigned, altered, expired, revoked or replayed state | Owner, 2026-12-18 |
| Where the probe runs | A Linux machine outside the operator's network that the operator controls, reached by the gateway over SSH | Owner (Q2) |
| Unit of probe work | One SSH session per host and at most 4 of its addresses, up to `parallel_hosts` sessions at once under a total rate for all of them, never two sessions that share an address. The gateway writes each check's line as it arrives | Owner, 2026-12-18 (Q9). This draft (address rules) |
| Daily runs | One timer starts the passive run of every domain. When it ends, the gateway starts the active run itself | This draft |
| Answers from the internet | Parsed in `seawall-lookupd`, a separate process with no key and no access to the record, not in the gateway | Owner (Q10) |
| Open remote-access ports | A finding by default. An approver records an exception for a port that is meant to be open | Owner (Q11) |
| Cert Spotter | Off by default. The argument `--certspotter` of `seawall-lookupd` turns it on, and the packaged unit does not pass it. The answer of a search gives it the state `off` | Owner (Q12). This draft (argument and state) |
| The probe's address | The probe checks its public address by two independent methods before each run and every 15 minutes, and refuses when the authorisation does not name it | Owner, 2026-12-18 |
| Legal review | The active checks ship only after it | Owner (Q3) |
| Scanners | Seawall's own Rust code first. Then nuclei with a reviewed template set that grows release by release, held to the session's confirmed addresses by a proxy and resolver of the probe and, where the system allows it, a network namespace  | Owner, 2026-12-18 |
| Findings | A guidance card for every outside finding, naming a related inside check where one exists. No outside-to-inside fix mapping | Owner, 2026-12-18 |
| Record | Same record, format version 3 with two new kinds and four new states. The check library brings version 2 and the rule that the reader accepts every older version | Owner (version order), this design (contents) |
| Language | Rust for every program and test tool of domain assessment: the lookup service, the probe, the range stubs, the data tool and the range tests. Shell only for thin glue that starts containers or orders existing scripts, with the reason at each such file | Owner, 2026-12-18 |
| Data files | Outside check files, port list, labels, selectors, provider list, root hints and the nuclei template set are built into the gateway, `seawall-lookupd`, the command line and the probe | This draft |
| Test range | Containers on an internal dual-stack network in the `integration` workflow, with a packet capture of the tool and the probe | This draft |

### What changes in the other parts' parts

| Part | Change |
| --- | --- |
| Gateway | New operations for domains, runs and the probe. A client of `seawall-lookupd`, which does the DNS, CT, RDAP and proof-file work (part one). A probe key with its own argument (part two). The SSH connection code is in `ssh.rs`, which `read.rs` uses for the targets. The probe link will use it too (not built yet). |
| Lookup service | New: the program `seawall-lookupd`, its user `seawall-lookup` and its unit. See "The lookup service". |
| Executor | No change. It keeps using `gateway::read` with the same interface. |
| Helper | No change. Domain assessment adds no fact and no step type, so the helper checksums of the check library stay the same and targets need no reinstall. |
| Scope file | A new optional table list `[[domain]]`  and an optional table `[probe]`. A file without them is valid and behaves as before. |
| Roles | Same two groups. "Gateway operations" lists who runs each new operation. |
| Approval model | The base design approves each fix. Domain assessment adds standing approvals: an approver records the authorisation and confirms hosts, and runs inside them need no further approval. "Alternatives Considered" weighs per-run approval. Each approval is signed with the approver key of the check library ("Signed domain decisions"). |
| Check files | A second kind, outside check files, in `checks-library/outside/`. The inside format of the check library does not change. |
| Record | Format version 3. Kinds `proof` and `discovery`. States `proved` and `not_proved`, and outcome states `completed` and `stopped`. New actions on existing kinds. |
| Retest | `seawall retest` and its timer do not change: they re-run inside checks behind closed findings and open findings that only a person can fix, and run every inside check with `retest = "always"` on every target. Outside checks get the daily chain of "Runs". |
| Stop | `seawall stop` also refuses new runs and closes every open probe session and every lookup of a passive run. |
| Status | `seawall status` also shows outside check lines, each domain's proof and authorisation, the allowlist state, the last completed run of each kind, and the stale and `overdue` marks. |
| Threat model | New rows for the lookup service, the outside traffic, the probe, its key and the address echo services. |
| Privacy | The base design sends nothing off its machine except SSH to targets. "Outbound traffic" lists what domain assessment sends. |

### Machines and processes

```text
 operator ── seawall (command line)
                 │ /run/seawall/gateway.sock
                 ▼
        seawall-gatewayd  (user seawall-gw)
        scope file, record, read key, probe key (part two)
           │                  │                             │
           │ SSH, read key    │ /run/seawall-lookup/        │ SSH, probe key, pinned host key (part two)
           │ (base design)    │ lookup.sock                 │
           ▼                  ▼                             ▼
   targets with        seawall-lookupd              probe machine (outside the network)
   the helper          (user seawall-lookup,        seawall-probe serve   (user seawall-probe)
                       no key, no record)           /etc/seawall-probe/allowlist.toml (root, 0644)
                       DNS from the root down,      /etc/seawall-probe/limits.toml    (root, 0644)
                       CT search, RDAP,             /etc/seawall-probe/egress.toml    (root, 0644)
                       proof file                    │
                              │                          │ DNS to the domain's servers, address echo checks
                              │                          │ TCP, TLS, HTTP, SMTP to confirmed addresses only
                              ▼                          ▼
                        the internet               the internet
```

The gateway always connects out to the probe. The probe never connects to the tool's machine, so the operator's network needs no inbound rule.

### The lookup service

`seawall-lookupd` sends every query of the tool's machine to the internet and parses every answer: the DNS queries of the resolver, the CT searches, the RDAP lookups and the fetch of a proof file. It runs as the user `seawall-lookup` in the unit `packaging/seawall-lookupd.service`. It holds no key, cannot read `/var/lib/seawall` or `/etc/seawall`, and writes no record line (Q10). The gateway decides what to ask and writes every record line. Built today are all operations except `proof_file`, and the gateway's client `crates/gateway/src/lookup_client.rs`, which `domain_prove`, `domain_daily` and `discover` use for `proof_dns`, and `discover` also for `resolve`, `resolve_agreed`, `ct` and `rdap`. A `proof_file` request gets `bad_request`.

**Start.** The unit runs `ExecStart=/usr/local/bin/seawall-lookupd --socket /run/seawall-lookup/lookup.sock`. A release build has one more argument, `--certspotter`, which takes no value and turns Cert Spotter on (Q12). An operator adds it with a systemd drop-in, which a new install of the unit keeps. `seawall uninstall` does not remove the drop-in, because the operator made it. The program binds the socket itself, as the gateway binds its own: it removes a socket file left by an earlier run, binds, and sets the mode. A socket that accepts a connection, or a file of another kind at the path, stops the start. The connect to an existing socket never waits. A full backlog of a process that accepts nothing gives an error at once on Linux and counts as a socket in use. The gateway probes its own socket in the same way. A start error exits 1 with one line on standard error, and a usage error exits 2. There is no socket unit. `Restart=on-failure` and `RestartSec=5s`, as the gateway's unit. The program reads the system's certificate store once, at the start. When it cannot, it prints one line on standard error and starts: `ct` and `rdap` then give `source_unavailable`, and the other operations work. Cert Spotter stays `off` there without `--certspotter`.

**Socket.** It listens on `/run/seawall-lookup/lookup.sock`. The folder is `seawall-lookup:seawall-lookup`, mode 0750. The program sets the socket's mode to 0660 after it binds, and the unit sets `UMask=0007`, so the group can connect. `packaging/sysusers.conf` makes `seawall-gw` a member of the group `seawall-lookup`, so only the gateway and root connect. The lookup user is in no group of the gateway.

**Messages.** One connection for each request: one JSON request line of at most 64 KiB, and one JSON response line of at most 4 MiB, read and written with the bounded line reader of `crates/domain/src/line.rs`. Every request has `op` and `run` (the run id, or null outside a run). Unknown keys refuse the request. The types are in `crates/domain/src/lookup.rs`, shared by both programs.

| `op` | Request fields | Response fields when `ok` is true |
| --- | --- | --- |
| `resolve` | `name`, `types` (a subset of `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `CAA`, `PTR`) | `name`, `rcode` (`noerror`, `nxdomain` or `servfail`), `error` (null, `timeout`, `malformed` or `limit`), `answers`: `A` and `AAAA` (addresses), `CNAME` (one name or null), `MX` (`preference`, `exchange`), `NS` (names), `TXT` (strings), `CAA` (`flags`, `tag`, `value`), `PTR` (names). Each list holds at most 64 entries |
| `resolve_agreed` | `name`, `type` (one of the types of `resolve`) | Those of `resolve`. `error` can also be `disagree` |
| `proof_dns` | `domain` (at most 238 characters, so that the name of its proof record fits), `token` (64 lower-case hex digits) | `domain`, `error` (null, `timeout`, `malformed`, `limit` or `servfail`), `servers`: entries of `name`, `address` (or null) and `answer` (`token`, `cname`, `other`, `none` or `no_answer`), `cname`: null, or `name` (the target of the CNAME) and `servers` (the same entries, without the answer `cname`). At most 32 entries over both lists. "Ownership proof" gives the meaning of each value |
| `proof_file` | `host`, `token` | `url`, `address` (null when no address was allowed), `status` (the HTTP status or null), `answer` (`token`, `other`, `none`, `no_answer` or `reserved_address`) |
| `ct` | `domain` | `sources`: one entry for `crt.sh` and one for `certspotter`, each with `state` (`ok`, `failed` or `off`), `reason` (null, `timeout`, `http_<status>`, `too_large`, `malformed` or `source_unavailable`) and `truncated` (null, `names`, `pages` or `bytes`, and only with `ok`). `off` says that the service was not asked, because its setting is off. Only `certspotter` can have it. `reason` and `truncated` are then null, and no name has that source. `names`: one entry for each name, with `name`, `sources` (the services that gave it) and `wildcard_below` (a certificate names `*.<name>`, which covers each host one label below the name and not the name itself). At most 10,000 names in all, sorted. One list for both services keeps the response under 4 MiB |
| `rdap` | `address` | `network` and `owner` (each at most 256 characters, or null) and `reason` (null, `timeout`, `http_<status>`, `too_large`, `malformed`, `source_unavailable` or `no_registry`). With a reason, `network` and `owner` are null |
| `end_run` | none beyond `run` | none. The service drops the run's delegation cache and the addresses of the services that it asked |

Names are lower-case DNS names of at most 253 characters, addresses are in their canonical text form, and each text value (a TXT string, a CAA value) is cut to 4 KiB. A refused request gets `{"ok":false,"error":<"bad_request", "busy" or "internal">,"detail":<text of at most 256 characters or null>}`. `busy` answers any request of a second run except `end_run` while the current run has an open request ("Runs of the service").

**Connections.** The service serves at most 16 connections at once, and more callers wait in the socket's backlog. That wait counts toward the 90 seconds that the gateway waits, so the gateway's client keeps at most 16 connections open. A request over that limit waits in the client, and its 90 seconds cover that wait, the connect, the request line and the response. When they end in that wait, the text of `lookup_unavailable` says that no connection was free, and otherwise that no response came. At most 56 requests are at the client at once: one for each of the 24 ordinary places of the operators and the 24 of the approvers, and the 8 that a run has open. A run that has ended adds its `end_run`, for at most 5 seconds. The service waits at most 10 seconds for the whole request line, and at most 10 seconds for the caller to take the response. Then it closes the connection. While a request runs, the service watches the caller's side: when the caller closes it, or sends anything after its line, the service drops the request with its queries and its HTTPS request, and closes the connection. A TCP connect that has begun ends by its own limit of at most 30 seconds, and sends no request. So the caller keeps its side open until it has the response. A line over 64 KiB or one that does not parse gets `bad_request`. The service logs start errors and socket errors to standard error, never a name or an answer.

**Runs of the service.** The service has one current run, with its delegation cache, the checked addresses of the CT and RDAP services that it asked, and its open requests. A request is open until its result is ready, so a caller that reads slowly does not hold the run.

*   The rules here for a `resolve` hold for a `resolve_agreed`, a `proof_dns`, a `ct` and an `rdap` too.
*   A run looks the host of a CT or RDAP service up once (row T8). A failed request to the host drops its addresses, so the next request looks it up again.
*   A `resolve` of the current run uses its cache. The requests of one run share the cache and run at the same time. They share the limits of "State". A `resolve`, a `resolve_agreed` or a `proof_dns` never waits for another request to finish. A `ct` waits for the `ct` before it, and an `rdap` for the `rdap` before it. The wait for a turn counts toward the 80 seconds of each request.
*   A `resolve` of another run gets `busy` while the current run has an open request. Otherwise the other run becomes the current one, with an empty cache. So a run whose `end_run` never came blocks nothing.
*   A `resolve` with `run` null belongs to no run. It has a cache of its own for that one request, and never gets or causes `busy`.
*   `end_run` of the current run drops its cache. Its open requests finish, and until then another run still gets `busy`. The zone cuts that they still find go into the emptied cache. `end_run` of any other run changes nothing. The answer is always `{"ok":true}`, so it can be repeated.

**Checks on both sides.** The lookup service parses each raw answer within the limits of this section and builds its response from the parsed values, never from raw bytes. The gateway parses the response again against the same types and limits. A response that fails gives `check_failed` with `lookup_bad_output`. A lookup service that does not answer within 90 seconds gives `check_failed` with `lookup_unavailable`, and so does one without a socket, with a full backlog, or that closes the connection before the end of its response line. The client gives a refusal, such as `busy`, to its caller as an answer, and never sends a request again by itself. The text that it adds to a reason has at most 256 characters. It can repeat text of the service, so a control character, and one that hides or moves text, is written as its escape, such as `\u{1b}`. An operation that needs a proof check refuses with `lookup_unavailable` ("Reasons").

**Resolver.** The resolver of `crates/domain/src/dns.rs`, which `seawall-lookupd` and the probe both use, follows these rules:

*   It starts from the built-in root hints and sends non-recursive queries with EDNS0 and a UDP size of 1232 bytes, each from a new socket with a random source port and a random query id from `rand`. When a port is in use, it tries another one, at most 16 in all. While no reply comes, it sends the same datagram again after 1 second and after 3 seconds, from the same socket and with the same id, because a datagram can get lost. A truncated answer is asked again over TCP. Each query, with all its repeats, waits at most 5 seconds. A UDP reply over 1232 bytes is malformed, and a TCP message is at most 65,535 bytes.
*   It accepts a reply only from the address and port it asked, with the query's id, and with a question section equal to the query (the name compared without case, the type and the class). It drops any other datagram and waits on. A reply with the right id that does not parse is malformed.
*   A referral counts only when its NS owner name is the query name or one of its parents, and lies inside the zone of the server that answered and strictly below that zone, so each referral makes progress. Glue A and AAAA records count only for the NS names of the referral that lie inside the zone of the server that answered. For a root server, that is every name. The rule cannot be stricter: the servers of `com` have their names under `net` and those of `net` too, so without the root's glue neither zone resolves. Glue serves only as a server address of that delegation, never as an answer. Other NS names are resolved on their own from the root, at most 4 levels deep.
*   **Order of the servers.** The known IPv4 addresses of a zone come first, then its known IPv6 addresses. A server that gave no reply earlier in the request is asked after the zone's other known addresses, so it does not cost its wait again for each type. Only when no known address gave a usable reply does the resolver look up the NS names, one name at a time: its A records, and its AAAA records only when no IPv4 address of it gave a usable reply. It looks up a name with a known address too, because that address can be old, and asks only the addresses that it has not tried for this question. An address that a lookup finds and that gave no reply earlier in the request is asked after all the lookups. The silent servers with known addresses come before the lookups, because the lookups can use up the budget of the request. The lookup of an NS name never asks a silent server again. A lookup that leads back to a zone whose NS names are being looked up asks the known addresses of that zone, because a server that failed for one question can still give the address of another server. It does not look up the NS names of that zone again. So a zone with six or more server names of its own, or four with an IPv4 and an IPv6 address each, whose servers all refuse, can use up the 64 queries and end in `limit` in place of a null error. When an address that a lookup found gave a usable reply, all addresses of that lookup go into the cache, before the zone's other addresses. The address that gave the reply comes first. The resolver keeps at most 64 NS names and 64 addresses of a zone, because a request sends no more queries than that.
*   Only an authoritative reply counts as an answer, as an empty answer or as NXDOMAIN. Answer records count only when their owner is the query name or a name of its CNAME chain in that reply, and lies inside the zone of the server that answered. A chain has at most 8 links, and a repeated name is a loop. Other records of the answer and the additional sections are dropped. The type `CNAME` asks for the first link of the query name and follows nothing.
*   **End of a chain.** A reply can hold a CNAME link and no record of the asked type for the last name. It is an empty answer or NXDOMAIN for that name only with a proof: an SOA record in the authority section whose owner is the last name or a parent of it, inside the zone of the server that answered. Without the proof, also with the code NXDOMAIN, the resolver asks again for the last name, from its closest cached zone cut or from the root. The target can lie in another zone, in a delegated child zone or in the same zone. The links count on over the replies for one type, and start again for the next type.
*   **A reply without a link.** An authoritative reply with no record for the query name is an empty answer or NXDOMAIN, with or without an SOA record. The one exception is a reply with the code NOERROR, no SOA record and a referral that counts: it is a referral, also with the authoritative flag.
*   A server is passed over for the next address when it answers `SERVFAIL`, `REFUSED` or any other error code except NXDOMAIN, when its reply is malformed or is neither authoritative nor a referral that counts, and when it does not reply. A connect, send or receive that fails at once, such as on a closed port or without a route, counts as no reply and costs no wait. So a machine without an IPv4 route spends one query on each IPv4 address before it asks an IPv6 one, and a lookup there can end in `limit`.
*   **Budget.** One `resolve` request, over all its types and the names of its servers, follows at most 16 referrals, sends at most 64 queries and ends within 80 seconds, inside the 90 seconds that the gateway waits. A query with all its repeats, over UDP and TCP, counts once. A `proof_dns` request has the same 80 seconds. Its search for the name servers and their addresses sends at most 64 queries, with at most 16 referrals for each name that it looks up. Its TXT queries come on top, at most 32, and run at the same time. A `resolve_agreed` request has the limits of a `proof_dns`, counted over the name and its aliases.
*   **Delegation cache.** Within one run, the resolver keeps zone cuts, their NS names and the addresses of those names, for the record's TTL and at most until the run's `end_run` or 2 hours. It keeps no final answer, at most 10,000 zones, and at most 32 MiB of zones by its own estimate. When a zone does not fit, the resolver drops the expired zones and tries once more. A zone that still does not fit is not stored, and a cached zone that new addresses make too large stays as it was. The limit in bytes is for hostile referrals: a zone with 64 long NS names and 64 addresses takes about 26 KB, so 10,000 of them come near the `MemoryMax=256M` of the unit. 10,000 zones with 4 server names and 8 addresses each fit. The queries of a `proof_dns` and the record queries of a `resolve_agreed` always go to every authoritative server that the search finds from these zone cuts ("Ownership proof"), so a removed TXT record shows at once.
*   **Address policy.** Before any connection, to a DNS server, a CT service, an RDAP service or a proof file's host, the address passes the reserved-block check of `domain::net`. A name whose only addresses are reserved gives `reserved_address` for a proof file, and a zone whose server addresses are all reserved gives `limit` for a query.
*   **Names and texts.** The name form of the messages allows `_`. It holds for the name of the request and for each name in the response, except that an MX exchange can be `.`. A reply with another form there is malformed. Record owners, NS names and chain links can have any form, so a PTR query follows classless reverse delegation, with labels such as `0/25`. A TXT record is its strings joined. A TXT record and the value of a CAA record are decoded as UTF-8 with replacement characters, and cut to 4 KiB between two characters.

**Every server must agree.** `resolve` takes the first usable answer, so it does not see that another server holds other records. `resolve_agreed` asks every address of every authoritative name server of the name for one type, and gives an answer only when all of them agree. `crates/domain/src/servers.rs` holds it, with the search for the servers that `proof_dns` uses too ("Ownership proof", "Which servers" and "Addresses").

*   **What agrees.** A usable reply gives records, no record of the type, no such name, or an alias to a name. Two replies agree when they give the same. The order of the records, a repeated record and the TTL do not count. A record is repeated only when its data is equal. Two TXT records that hold one text in different strings are two records, so a server with only one of them disagrees. The split into strings alone is no difference between two servers. `answers` holds each record once, in the order of the first reply, so it can hold one text twice. The service compares the whole lists and only then cuts to 64 entries.
*   **Aliases.** When every server gives the same first link, the request searches the servers of its target and asks all of them too. A record of the target in an earlier reply does not count, because only its own servers speak for it. The chain has the limits of `resolve`: 8 links, and no loop. The type `CNAME` follows nothing.
*   **A server without a usable answer** fails the request. The rule is that of the proof: at least one address of each name server gives a usable reply, and none gives a bad one. An address without a reply does not fail a server whose other address replied. A truncated reply without a whole one over TCP is a bad reply.
*   **Which failure counts.** When two usable replies differ, the error is `disagree`, also when another server failed. Then comes the error of the search, as `error` of "Ownership proof" gives it, with null in place of `servfail`. Then come the servers without a usable answer: `limit`, then `malformed`, then `timeout` when none of them replied, else null. A failed lookup of a server's addresses counts as a reply, so it gives null. A name server without an address, or with only reserved addresses, counts as a server that did not reply, so it gives `timeout` when no other server failed. A name without a zone below the root has no server to ask and gives null too. The first name of the chain that fails ends the request.
*   **Limits.** At most 64 queries for the search, at most 32 record queries and 80 seconds, over the name and its aliases together. More than 32 addresses give `limit`. The record queries of one name run at the same time and keep the 20 queries a second of "State".
*   The service compares the records and does not send the list of each server, because 32 lists of 64 texts of 4 KiB do not fit the 4 MiB of a response.

A request has one `rcode` and one `error` over all its types. A failed type ends the request, so it never looks like an empty one. The first row that fits decides:

| Case | `rcode` | `error` | `answers` |
| --- | --- | --- | --- |
| Two servers gave different answers. Only for `resolve_agreed` | `servfail` | `disagree` | `{}` |
| Every server was passed over for a type, also after other types succeeded | `servfail` | `timeout` when none replied, `malformed` when a reply did not parse, else null. When a zone has no server address to ask, the lookups of its NS names decide in the same way | `{}` |
| Over 8 links, a loop, over 16 referrals, 64 queries or 4 levels, NS names without an address that lead back to each other, or a zone with only reserved server addresses, for any type | `servfail` | `limit` | `{}` |
| The 80 seconds ran out, for any type | `servfail` | `timeout` | `{}` |
| One type gave NXDOMAIN, and another type except `CNAME` gave records or an empty answer. The servers contradict each other | `servfail` | null | `{}` |
| NXDOMAIN, for the query name or for the end of its chain | `nxdomain` | null | A key for each asked type, each list empty. `CNAME`, when asked, holds the first link, or null without a chain |
| Every type answered, and a list was cut to 64 entries | `noerror` | `limit` | A key for each asked type, the cut list with its first 64 entries |
| Every type answered, with records or with an empty answer | `noerror` | null | A key for each asked type. An empty list, or null for `CNAME`, means that the servers have no such record |

The keys of `answers` are exactly the asked types, or none for `servfail`. So `CNAME` is left out when it was not asked, also when an A query followed an alias.

**Sandbox.** The unit sets `User=seawall-lookup`, `Group=seawall-lookup`, `UMask=0007`, `RuntimeDirectory=seawall-lookup`, `RuntimeDirectoryMode=0750`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `InaccessiblePaths=/var/lib/seawall /etc/seawall`, `TemporaryFileSystem=/run:ro`, `BindPaths=/run/seawall-lookup`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `ProtectProc=invisible`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `IPAddressDeny=` with every reserved block of "Scope file", `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, `CapabilityBoundingSet=` and `MemoryMax=256M`. So after a parser flaw, the service itself still sends nothing to a host on the operator's internal network, even past the code's own address policy. The program binds a Unix socket, so `AF_UNIX` stays allowed, and a daemon of the machine can reach such a host for it. An example is systemd-resolved, which looks up names on the internal network. So the unit gives the service an empty, read-only `/run` with only the folder of its own socket, which hides the sockets of resolved, D-Bus, the journal and every other daemon there. A socket in the abstract namespace stays reachable, and so does a socket file outside `/run` and `/tmp` that the user `seawall-lookup` can open. The gateway's unit has `Wants=` and `After=seawall-lookupd.service`, so a start of the gateway starts the lookup service, and the gateway also runs when the lookup service is missing, fails or stops. `/var/lib/seawall` and `/etc/seawall` must exist, or systemd does not start the unit. The domain range runs the programs without systemd, so the unit's keys are checked by `scripts/tests/test_packaging.sh`, and the address policy by the range's capture.

**State.** Only the delegation cache and the addresses of the CT and RDAP services, in memory. The rate limits live in the process and hold over all requests together: 20 DNS queries a second, one CT search at a time, and one RDAP request at a time with at least 1 second between two starts. Two DNS queries start at least 50 milliseconds apart. A `ct` and an `rdap` each end within 80 seconds, and the wait for a turn, the DNS lookup and every HTTPS request count toward them. The wait for a DNS query's start counts toward the 80 seconds of the request and not toward the 5 seconds of the query, and a query with its repeats and its TCP retry counts once. The gateway keeps the one-run rule, so the lookup service serves one run at a time.

### Outbound traffic

This is the one list of what the programs of domain assessment send off the tool's machine and the probe machine. G1, G2, "Legal limits", the template `docs/authorisation.md`, the privacy statement and the capture tests refer to its rows by number and do not repeat them. A change of a row changes those texts too, and goes to the lawyer again ("Legal limits").

| Row | From | To | What, and how much | Part | When |
| --- | --- | --- | --- | --- | --- |
| T1 | `seawall-lookupd` | Root and top-level DNS servers. For a proof, and for the MX, TXT and CAA records of the apex, also the domain's own DNS servers, the DNS servers that hold the addresses of its name servers, and the same servers for the target of a CNAME at the proof label or at the apex | Non-recursive NS, A and AAAA queries that find zone cuts, name servers and their addresses, under the resolver's rules. At most 16 referrals for a name. At most 64 queries for one proof request, and for each of the three requests at the apex. A zone cut in the delegation cache is not asked for again. Requests that run at the same time can each ask for one that is not there yet | One | Every resolution of T2 to T4 and T8 |
| T2 | `seawall-lookupd` | The domain's authoritative DNS servers, and those of the target of a CNAME at the proof label | One TXT query for `_seawall-proof.<domain>` to each address of each server of the domain, and one for the CNAME target to each address of each of its servers. At most 32 in all | One | `domain prove`, the daily chain, and before an active run that has no `proved` result less than 10 minutes old |
| T3 | `seawall-lookupd` | The domain's authoritative DNS servers, and those of the target of a CNAME at the apex. For SPF also those of the names that its records include or redirect to, which are often third parties | A, AAAA and CNAME queries for the apex, for each CT name (at most 10,000), for each of the 50 labels, for each host of the record that is not gone and for one random label (the wildcard test). MX, NS, TXT and CAA at the apex, where MX, TXT and CAA go to each address of each server, at most 32 queries for each type. TXT at `_dmarc`, `_mta-sts` and each DKIM selector (at most 52). TXT at the names that SPF records include or redirect to: at most 20 besides the domain for one SPF record, and at most 10 for each record when there are several. A and AAAA of each confirmed host when an active run is planned. At most 20 queries a second, and at most 30 minutes for each domain | One, and two for the planning | Passive runs, and the start of each active run |
| T4 | `seawall-lookupd` | The reverse DNS servers of an address | One PTR query for each new address. In a later run, one more while the answer is missing for a reason that can pass ("Host classes and the provider list"). None for a reserved address | One | Passive runs |
| T5 | `seawall-lookupd` | crt.sh | One HTTPS GET that carries the domain name, at most 16 MiB | One | Passive runs, once for each DNS-proved domain |
| T6 | `seawall-lookupd` | Cert Spotter, only with `--certspotter` (Q12) | HTTPS GETs of the issuances of the domain, one page at a time, at most 10 pages of at most 16 MiB. Requests without a key have a limit, which looks like 10 an hour (assumption A4) | One | Passive runs, once for each DNS-proved domain |
| T7 | `seawall-lookupd` | The regional internet registries' RDAP services | One HTTPS GET that carries the address, at most 1 MiB, one at a time and at most one a second. None for a reserved address | One | Passive runs, for each new address, and in a later run once more while the answer is missing for a reason that can pass |
| T8 | `seawall-lookupd` | The DNS servers of crt.sh, Cert Spotter (only with `--certspotter`), the RDAP services and a proof file's host | A and AAAA queries for their names, once a run | One | Before T5 to T7 and T9 |
| T9 | `seawall-lookupd` | An address of the file-proved host that passed the reserved-block check | One HTTPS GET of the proof file, at most 64 KiB, no redirect | Two  | `domain prove`, the daily chain, and before an active run that has no `proved` result less than 10 minutes old |
| T10 | `seawall-gatewayd` | Targets of the scope file | The base design's SSH with the read key, unchanged | Base design | As the base design says |
| T11 | `seawall-gatewayd` | The probe machine | SSH with the probe key: one session for each `hello` and each planned session | Two | `probe check` and active runs |
| T12 | `seawall-probe` | The DNS servers of T1 and T2 | The probe's DNS proof: the search of T1, then the TXT queries of T2, at most 32 in all | Two | Once for each domain in a run, and again after 10 minutes |
| T13 | `seawall-probe` | The address under test of the file-proved host | One HTTPS GET of the proof file, with the host name in the TLS SNI and the `Host` header, at most 64 KiB, no redirect | Two | As T12, for a file-proved domain |
| T14 | `seawall-probe` | The services of `egress.toml` | For each address family in use: one DNS query to a `[[dns]]` server, one HTTPS GET of an `[[https]]` echo after resolving its name by T1, and one TCP connect to port 25 of each `[[smtp]]` entry until one completes, closed at once with nothing sent. Each to a listed operator | Two | Before a run's first session and again when the last check is more than 15 minutes old |
| T15 | `seawall-probe` | Each address of a session, which is confirmed and resolves now | The sweep: one TCP connect to each of the 47 ports of `ports.toml`. Then, only on ports open in the sweep: at most 9 TLS handshakes on each of the 5 TLS ports, one `GET /` on each of the 2 HTTPS ports, one GET for each of the 5 exposed-file paths on each of the 4 HTTP and HTTPS ports, one GET of the MTA-STS policy, one STARTTLS exchange on each of the 4 mail ports (greeting, `EHLO` or `CAPABILITY`, `STARTTLS`, the handshake, `QUIT`), one key exchange with one `none` authentication on each of the 2 SSH ports, and one AXFR request on port 53. At most 47 connects and 75 later operations, at the rates of `limits.toml` and within `address_seconds` | Two | Each session |
| T16 | `seawall-probe`, through its proxy | Each address of a session | The requests of the reviewed nuclei templates, at most 5 for each template, of the protocols that the capture test of the isolation method in use passed (`http` only for method B) | Two  | Each session |
| T17 | The operator, by hand | Debian or Ubuntu mirrors, and the GitHub release pages of nuclei and nuclei-templates | The install steps of `docs/install.md` and `probe/install.md`. Nuclei and its templates | Two | Install and upgrade only |

A DNS query without a reply can leave as three equal datagrams ("The lookup service"). Seawall's programs send nothing else at run time. A person starts the build-time command `seawall-data providers` before a release. It is no part of a run, and "Host classes and the provider list" says what it asks. The command `seawall-data nuclei-templates` uses no network. Nuclei runs with no update check and no template update. The operating systems of both machines send their own traffic, such as time synchronisation and package updates, which this list does not cover. Part one sends nothing to a host of the domain except the DNS queries of T1 to T3 to its DNS servers. The DNS servers of the names in its SPF records, often those of a third party, get the TXT queries of T3.

The check traffic of G1 and G2 is T15 and T16. T12 to T14 are exempt destinations: they are not confirmed addresses, and each is limited to the queries above.

### Ownership proof

**Token.** `seawall domain add <domain>` makes a token: 32 random bytes from `rand`, in lower-case hex. The record holds the token, because the token is public once published.

**DNS proof (part one).** The operator adds a TXT record `_seawall-proof.<domain>` with the value `seawall-proof=<token>`. The proof covers the domain and every name under it.

*   The gateway sends a `proof_dns` request to `seawall-lookupd`. Its resolver starts from the built-in root hints and follows referrals down to the domain's zone under the rules of "The lookup service". It resolves each server's addresses the same way and sends a non-recursive TXT query to each address (row T2). Asking the authoritative servers directly avoids a resolver cache that still holds a removed record. The service sends the answers and no verdict. The gateway checks the response again and judges it with `domain::proof::proved`.
*   **Verdict.** The proof is `proved` only when `error` is null, there is a name server, and every name server gives the token. One name server without it makes the result `not_proved`, also when it is only silent, and is named. So one dead name server fails the proof until it answers or leaves the zone.
*   **A server is a name.** A name server gives the token when at least one of its addresses gives it and none of its entries is `other` or `none`. An address that gives no reply does not fail a server whose other address gives the token, because a tool machine without IPv6 gets no reply from any IPv6 address.
*   **Answers.** `token` is an authoritative reply with a TXT record equal to the whole value. `other` is TXT records of which none is equal, or a CNAME to another target than the one in `cname`. `none` is a reply without a TXT record that counts: an empty answer, NXDOMAIN without a CNAME (also when the reply holds a TXT record), an error code, a reply that is not authoritative, a referral, a malformed reply, a truncated reply without a whole one over TCP, a CNAME loop, or a CNAME target that the messages have no form for. `no_answer` is no reply in 5 seconds, a closed port, no route, a reserved address, which gets no packet, or a name without an address. An address that sent any reply to the query, also a truncated one, is never `no_answer`.
*   **CNAME.** A CNAME at `_seawall-proof.<domain>` is followed once, so the operator can point the label at a zone that an automation of theirs updates. The entry then has the answer `cname`, and the first target in the order of the list counts. Every name server of the target must give the token too. They are always asked, also when the first reply holds the target's record already. A second CNAME there is `none`.
*   **Which servers.** The referrals end in a zone. Its servers are asked for the NS records of the domain, and then of each parent name up to that zone, because a zone can hold a child zone on the same servers without a referral. The first name with NS records is the domain's zone. The set is these NS names, with the names of the delegation when the referrals ended in the same zone. So a domain that is no zone of its own has the servers of the zone around it. When the servers of the zone where the referrals ended give no NS records for that zone, only the names of the delegation are known. They are still listed and asked, but `error` is set, because the zone can have a server that the delegation does not name. A repeated proof of the same run starts from the run's cached zone cut, so after a new delegation it can still ask the old servers, for the record's TTL and at most until `end_run` or 2 hours. The root zone never counts: a name under a top-level domain that does not exist has no servers and is not proved.
*   **Addresses.** Each NS name is looked up for A and for AAAA records, never taken from glue. When the lookup of a family fails, the name gets an entry with `address` null and `none`, beside the addresses of the other family, because it can have an address that nobody asked. So a dead server whose name lies inside its own dead zone has that one entry. A name with no address in either family has one null entry with `no_answer`. These lookups do not ask a server again that gave no reply earlier in the request.
*   **`error`.** It says that the lists can be incomplete, and then the proof is never `proved`, whatever the entries say. Each failed NS question sets it: `timeout` when no server replied, `malformed` when a reply did not parse or an NS name has another form, `limit` at a limit of the resolver, and `servfail` when servers replied and none gave a usable reply. An empty answer from the servers of the domain's own zone, to the question for the NS records of that zone, sets `servfail` too. When the question for the domain fails in the domain's own zone, the names of the delegation are still listed and asked. When it fails in a zone above, or the question for a parent name fails, the list is empty. The first error stays, but `limit` replaces an earlier one. A bad reply of one server, or a failed lookup of its addresses, sets no `error`, because its entry shows it.
*   **Limits.** More than 32 entries over both lists, or a search that uses up its queries or referrals, gives `limit` and empties the list that the search was for. A search for the target keeps the domain's own entries and the name of the target. When the 80 seconds run out, `error` is `timeout`, `servers` is empty and `cname` is null.
*   Outbound DNS on UDP and TCP port 53 must be open from the tool's machine. On a network that allows DNS only to its own resolvers, every proof is `not_proved` with the error `timeout` and no server names, because the root servers give no reply, and `seawall domain prove` says so. DNSSEC is not validated, so an attacker on the path can forge an answer. The probe's own check in part two is a second view from another network.

**File proof (part two).** `seawall domain add <domain> --proof file --host <name>` asks for the file `/.well-known/seawall-proof/<token>`, with the token as its content, on one web host. `crates/domain/src/proof.rs` holds the address of the file and the rule for its content, for `seawall-lookupd` and the probe. No program fetches the file yet.

*   The content is a proof when it is the token, alone or with one line feed or one CR LF after it, because an editor ends a file with a line end. Anything else is no proof: a space, a second line, an upper-case digit, or a page that only contains the token.
*   The gateway sends a `proof_file` request. `seawall-lookupd` resolves the host with its own resolver, drops reserved addresses, and fetches `https://<host>/.well-known/seawall-proof/<token>` from the first remaining address (row T9), with certificate validation against the system's root certificates, no redirect and a 64 KiB limit.
*   The proof covers that one host name only.
*   It does not cover the address's other ports, because a web root is often on a shared host. A host proved by file, whose address is not in a confirmed declared range, gets only the checks that read port 443 and are listed in step 11 of "Probe protocol (part two)", on port 443 only, with its name in the TLS SNI and the HTTP Host header. The probe connects to port 443 directly, with no sweep. The probe allowlist carries this limit.
*   Part one ships the DNS proof only, because fetching the file sends a request to the operator's web host.

**When the proof is checked.** Before each active run, the gateway requires a `proved` result less than 10 minutes old, and checks the proof again when it has none. The daily chain checks every domain. `seawall domain prove` checks one domain at once.

**Passive runs and the proof method.** A DNS-proved domain gets the whole passive run of "Passive runs (part one)". A file-proved domain proves control of one host, not of the domain's DNS, so its passive run checks the file proof, resolves the proved host (A, AAAA and CNAME), writes its `discovery` line and runs `cname-dangling` on it. It runs no CT search and no label queries. Each passive check of scope `domain` gets a `check` line with `not_checked` and the reason `file_proof_only`, so the status shows why those checks did not run.

**Lapse.** For both methods, a domain lapses when a `not_proved` result comes at least one hour after the earliest `not_proved` since its latest `proved` result, or since its token. The record gives the order of the results, and the earliest one is the one with the earliest time. A further `not_proved` never ends the lapse, also when it comes soon after the last one. A result whose time goes back starts no lapse and ends none, but the hour then counts from its time. So a clock that was ahead does not delay the lapse. A clock that was slow for a while can start a lapse early. While it is lapsed, passive and active runs of the domain are refused with `proof_lapsed`, and `seawall status` marks its outside findings stale. A new `proved` result ends the lapse, and so does a new token, which also clears the latest result. Confirmations and the authorisation stay valid if they have not expired. A single `not_proved` result before an active run refuses that run with `not_proved` and starts no lapse, so one failed query does not end the proof.

**The probe checks too (part two).** Before the first check traffic of a session, the probe makes the DNS proof check from its own machine with the token from its allowlist (row T12), or, for a file-proved domain, fetches the proof file from the address under test with the host name in the TLS SNI and the `Host` header (row T13). It keeps a `proved` result in `/var/lib/seawall-probe/proof.json` with the run id and the time, and uses it for later sessions of the same run for at most 10 minutes. When it does not find the token, it refuses the session with `probe_not_proved`. So a compromised gateway cannot make the probe test a domain whose DNS, or whose proof file, lacks the token.

### Written authorisation

`seawall domain authorise <domain> --document <file> --signed-by <text> --expires <date> --countries <codes> [--probe-address <address>]...`, by an approver. `--expires` is a date `YYYY-MM-DD`. `--countries` is a comma-separated list of ISO 3166-1 alpha-2 codes in upper case, such as `PT,DE`. `--probe-address` can be given twice, once for an IPv4 and once for an IPv6 address.

*   The command line reads the document (at most 16 MiB) and computes its SHA-256. Only the SHA-256 crosses the socket. Seawall does not store the document: the organisation keeps it, and the record's SHA-256 shows which document an approver recorded.
*   The approver signs the domain's new state, which holds these terms ("Signed domain decisions"). The gateway writes an `approval` line with action `authorise`. It holds the SHA-256, `signed_by` (1 to 256 characters), `expires`, `countries`, `probe_addresses` and the domain's declared ranges in the scope file at that time.
*   `expires` is the last day, in UTC, on which tests are allowed, at most 366 days ahead (assumption A2).
*   `countries` holds 1 to 50 codes (Q4).
*   `probe_addresses` holds the probe's public addresses, at most one of each family. An active run needs at least one. The probe checks them itself ("The probe's own address").
*   An active run needs an authorisation of the domain that has not expired and has not been revoked. A newer authorisation replaces the older one. `seawall domain revoke <domain>`, by an approver, writes an `approval` line with action `revoke`.
*   **Drift.** The gateway refuses an active run of a domain with `authorisation_scope` when the scope file declares a range that the authorised ranges do not contain, or when the probe's `hello` reports an `egress` address that is not in the domain's `probe_addresses`. The address that SSH reaches the probe at plays no part, because it can differ from the address that the probe's traffic leaves from. The operator then records a new authorisation.
*   `seawall status` shows an authorisation that expires within 30 days.

`docs/authorisation.md` (created) holds a template. It lists what the document must name: the organisation, the domains, the declared ranges, the traffic of rows T12 to T16 of "Outbound traffic", which it copies by reference, the probe's public addresses, the countries of the probe and of the targets, the period, the person who signs and their authority, and a contact for a stop request. The template is not legal advice (Q3).

### Signed domain decisions

The owner decided on 2026-12-18 that every approver decision of domain assessment carries an approver's signature: the authorisation and its revocation, each confirmation, unconfirmation and override that the probe allowlist carries, and each port exception. The keys and the signature code are those of the check library (its "Approver-signed plans", the check library): the same approver keys, the same enrollment file on the tool's machine, the same `SSHSIG` verification in `crates/protocol`. Only the namespace and the signed bytes are new. So a compromised gateway can no longer widen what the probe tests: it holds no approver key.

**The signed unit: a domain state.** An approver does not sign one decision alone. Each decision makes a new state of the domain, the whole set of its standing decisions, and the approver signs that state. The probe then needs only the latest state of each domain, and an older state, or a state with an entry removed or added, is visible as such. The gateway renders the state from the record with `crates/domain/src/decision.rs`, which the command line and the probe share. That module is built: it makes the next state from a decision, writes and parses the form, and verifies a signature. The steps of the gateway, the command line and the probe in this section are not built yet. The state is UTF-8 text, each line ending in a line feed, with no control character and no other bytes, at most 1 MiB, the lines in this order:

```text
seawall-domain 1
domain <domain>
seq <n, 1 for the first state of the domain, then one more for each>
prev <SHA-256 of the previous state's bytes, or 64 zeros for seq 1>
action <authorise, revoke, confirm, unconfirm, override, except, unexcept or sign>
approver <user name of the approver>
signed-at <UTC time, YYYY-MM-DDTHH:MM:SSZ>
probe-host-key <SHA256 fingerprint of [probe].host_key, as ssh-keygen -l prints it, or ->
proof <dns or file> <token, 64 hex digits> <file host, or ->
authorisation <document SHA-256> <expires YYYY-MM-DD> <countries, comma-separated>
signed-by <the signer text of the authorisation>
probe-addresses <one IPv4 address, one IPv6 address or both in this order, comma-separated, or ->
not-after <expires>T23:59:59Z
revoked <yes or no>
range <declared range of the authorisation>                 (one line each, sorted)
confirmed-range <range confirmed as a whole>                (one line each, sorted)
host <name> <address> [<address>]...                        (one line each, sorted by name, then address)
override <host> <address> <provider> <reason>               (one line each, sorted by host and address)
except <host> <port> <reason>                               (one line each, sorted by host and port)
end
```

Before the first `authorise`, a domain has no state, so the first state of a domain is always an `authorise`. An `override` or `except` line ends with its reason, which can hold spaces. A state of `revoke` keeps every line and sets `revoked yes`, so a revoked domain stays in the allowlist as revoked instead of vanishing. `sign` changes nothing but `seq`, `prev`, `approver`, `signed-at` and `probe-host-key`: an approver signs the current state again after a key rotation, or once the `[probe]` table exists for a domain authorised before it.

**One form.** The parser accepts only the bytes that the renderer writes for the same values, so another order, a repeated line, a number with a leading zero, a range with host bits or an address in another spelling is refused.

*   Host names sort by their bytes, addresses with IPv4 first and then by number, ranges by family, address and prefix length, and ports by number. The countries keep the order of the request, and no code comes twice.
*   `probe-addresses` is `-` for an authorisation from before the probe exists.
*   A reason has 20 to 1000 characters and a signer text 1 to 256. Neither holds a control character or three single quotes in a row, and neither starts or ends with white space. Spaces inside a text stay as they are.
*   A reason and a signer text also hold no character that can make a printed line look different from the signed bytes: a format character such as U+202E, a line or paragraph separator (U+2028, U+2029), or a character that shows nothing, such as the zero-width space U+200B or a variation selector. These are the characters of Unicode 18.0 with the general category `Cf`, `Zl` or `Zp`, or with the property `Default_Ignorable_Code_Point`.
*   The new state of an `authorise`, `confirm`, `override` or `except` has at most 1 MiB less 1 KiB. So a `revoke`, `sign`, `unconfirm` or `unexcept` that follows always fits in 1 MiB. This smaller limit is a rule for a new state, not for the form: the parser accepts up to 1 MiB.
*   The lines agree with each other. `seq` is 1 exactly when `prev` is 64 zeros, and the action is then `authorise`. `authorise` has `revoked no`, and `revoke` has `revoked yes`. Each `confirmed-range` is also a `range`. The `file` proof names a host, and the `dns` proof has `-`.
*   The parser does not judge the values against the outside: a reserved address, a provider's address, a port without the role `finding` or an expired authorisation still parses. The scope file, the gateway and the probe refuse those. The limit of 366 days is a rule for a new `authorise`, not for the form, so a later change of the limit leaves old states readable.

**What each action changes,** besides `seq`, `prev`, `action` and the three signing fields:

*   `authorise` replaces the terms, the declared ranges included, and sets `revoked no`. Hosts, overrides and exceptions stay. A confirmed range that the new terms no longer declare goes.
*   `confirm` of a host replaces its addresses, so an address that no longer resolves goes. `confirm` of a range needs exactly a declared range.
*   `unconfirm` of a host removes its `host`, `override` and `except` lines. It accepts a host that has only an `override` line. One host with neither a `host` nor an `override` line refuses the whole decision with `not_confirmed`.
*   When a confirmed range goes, by `unconfirm` or `authorise`, the exceptions of each host with no `host` and no `override` line go too. The state does not hold which hosts lay in the range, so this can also end the exception of a host in another confirmed range. Its port then shows as a finding again, and the approver sees the removed line before signing.
*   `override` and `except` add an entry or replace the one of the same host and address or port. `unexcept` removes one.

The state has no mark for `host_gone`. So when a host that was `host_gone` is confirmed again, it is the gateway that removes its `except` lines from the new state, before it renders the state ("Port exceptions").

**The signature.** An `SSHSIG` signature, the form of `ssh-keygen -Y sign`, with the namespace `seawall-domain` and hash `sha512`, over the state's bytes. The key kinds, the key file `~/.config/seawall/approver_ed25519`, `seawall key create` and `seawall key show` are the check library's. The namespace differs from the check library's `seawall-plan`, so a signed plan is never a valid domain state and the reverse.

**How the command line signs.** Each approver command of "Command line" (`domain authorise`, `revoke`, `confirm`, `unconfirm`, `override`, `except` and `sign`) runs in three steps:

1.  It sends `domain_draft` with the action and its arguments. The gateway checks the role and every refusal of that action, and answers with the new state and the latest signed state, with its `key_id` and signature.
2.  The command line verifies the latest signed state against `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked`, checks that the new state's `seq` is one more and its `prev` is the SHA-256 of the latest state, and prints the change as the lines that the new state adds and removes compared with the latest signed one, never the gateway's own account of it. A failed check stops the command with `state_unverified` and signs nothing.
3.  It asks once for the key's passphrase, signs with the `ssh-key` crate as the check library's `fix approve` does, and sends the action with `state`, `key_id` and `signature`. `--key <file>` chooses the key. `--signer ssh-keygen` runs `/usr/bin/ssh-keygen -Y sign -n seawall-domain -f <key>` instead, for a hardware key.

Off the tool's machine: `--export <folder>` stops after step 2 and writes `<domain>.<seq>.state` with the latest signed state beside it. The approver checks it on their own machine, signs it with `ssh-keygen -Y sign -n seawall-domain -f <key> <domain>.<seq>.state`, and runs `seawall domain submit <folder>`, which sends the state and its `.sig` file.

**The gateway.** Each approver operation of "Gateway operations" takes `state`, `key_id` and `signature`. After the refusals of the operation, and before any record line other than the `refusal`, the gateway refuses with:

*   `signature_missing`: no `state`, `key_id` or `signature`.
*   `state_changed`: the state differs, byte for byte, from the one that the gateway renders now from the record and the request, for example because another approval was recorded after the draft.
*   `key_unknown`, `key_not_yours`, `key_revoked` and `signature_invalid`: as in the check library, against `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked`.

So the gateway never records an unsigned approval. The `approval` line's `outputs` hold `seq`, `state_sha256`, `state`, `key_id`, `key_fingerprint` and `signature` (see "Record"), so the record alone renders the allowlist, and anyone can verify each approval with `ssh-keygen -Y verify`.

**The probe.** `/etc/seawall-probe/approvers` (root, 0644, a regular file) holds the enrolled approver keys in the form of the check library's `/etc/seawall-target/approvers`: at most 64 lines of `<key id> <key type> <base64 public key> [comment]`, and lines starting with `#`. The operator writes it from `seawall key show` of each approver, as `probe/install.md` says. Seawall never writes it. `seawall-probe serve` reads it at the start of each session, with the allowlist. The probe verifies each domain's state on its own, so one bad section refuses only its domain ("One domain at a time"). For the domain of a request, step 8 of "Probe protocol (part two)" refuses with the first that applies:

| Reason | When |
| --- | --- |
| `approvers_file_invalid` | `/etc/seawall-probe/approvers` is missing, not owned by root, writable by group or others, a link, or has a line of another form. Every domain is refused |
| `allowlist_unsigned` | The domain's section has no `signature` or no `key_id` |
| `allowlist_malformed` | The state is not exactly the form above, or names another domain than its section |
| `allowlist_key_unknown` | The key id is not in the approvers file, or the signature's public key differs from the enrolled one |
| `allowlist_signature_invalid` | The namespace, the hash or the Ed25519 signature is wrong, so the state was altered after it was signed, or a hardware-key signature lacks the user-presence flag |
| `allowlist_other_probe` | `probe-host-key` is `-` or is the fingerprint of none of the probe machine's `/etc/ssh/ssh_host_*_key.pub` files, so the state was signed for another probe |
| `allowlist_replayed` | The probe has seen a state of this domain with a higher `seq`, or the same `seq` with other bytes |
| `allowlist_expired` | The probe's clock is past `not-after` |
| `allowlist_revoked` | `revoked yes` |

**Replays.** After a domain's state passes every check up to `allowlist_replayed`, the probe records its `seq` and SHA-256 in `/var/lib/seawall-probe/seen/<domain>`, owned by the probe account, written with `O_EXCL` and a rename under a lock, and only to raise the `seq`. It does so at each session start for every domain of the allowlist, so a newer state is remembered from the first session after its install. An older allowlist installed later, which lacks a revocation, an unconfirmation or a removed override, is then refused for that domain. `hello` reports each refused domain in `allowlist_refused` with its reason, so `seawall probe check` shows it before a run.

**Rotation and revocation.** As in the check library: enroll the new key on the tool's machine and the probe, run `seawall domain sign <domain>` for each domain with the new key, reinstall the allowlist, then remove the old lines. When an approver's key is lost, the operator first removes its line from `/etc/seawall-probe/approvers`, which refuses every domain whose latest state it signed, and then has another approver sign those domains again.

**What it protects against.** A compromised gateway, gateway service user, probe key or record cannot make the probe test a host, address, range, override or domain that no approver signed, cannot change one entry of a signed state, cannot use a state signed for another probe, cannot use it after the authorisation expired, and cannot bring back an older state that the probe has seen. A false `approval` line no longer reaches the probe: without a valid signature it fails the gateway's check, and with one copied from an older line it fails `state_changed`.

**What it does not protect against.** A stolen approver key with its passphrase. Root on the tool's machine while an approver signs there, as in the check library. An approver who signs a state without reading the change that the command line prints. An older state installed on a probe that never saw the newer one, for example a fresh probe machine: the operator installs the file that `seawall probe allowlist` prints, whose `seq` values `probe/install.md` tells them to compare with `seawall domain hosts`. A wrong clock on the probe machine, which moves the expiry. Port exceptions do not limit the probe, so their signature protects the record and `seawall status`, not the probe.

### Scope file

The base design's scope file gains two optional tables. `[[domain]]` is built. `domain_add`, `domain_prove`, `discover` and `domain_daily` read its `name`, and `discover` also reads its `dkim_selectors`. `[probe]` is not built yet, and a file with it is invalid. The example shows every key. Its range lies in a documentation block, so it parses only in a build with `test-ranges`. A real file declares the operator's own public ranges.

```toml
[[domain]]
name = "example.org"          # a DNS name, lower case, no trailing dot
ranges = ["192.0.2.0/28"]     # declared ranges, 0 to 64 entries
dkim_selectors = ["s1"]       # 0 to 32 extra DKIM selectors

[probe]
host = "probe.example.net"    # a DNS name or an address, used for SSH only
port = 22
host_key = "ssh-ed25519 AAAA..."
```

*   `name` has two or more labels separated by dots, each of 1 to 63 characters from `a-z`, `0-9` and `-` that neither starts nor ends with `-`, at most 238 characters in all, so that the name of its proof record, `_seawall-proof.<name>`, fits in the 253 characters of a DNS name. The last label is not only digits: no such domain exists, and `192.0.2.10` and `127.1` are forms of an IP address.
*   A file holds at most 5 `[[domain]]` tables (assumption A1).
*   A range is IPv4 with a prefix of /16 or longer, or IPv6 with /48 or longer, parsed with `ipnet`. It must be written in its network form: `8.8.8.8/24` is refused, and the error names `8.8.8.0/24`. Cutting the host bits silently declares more addresses than the operator wrote. A range that overlaps a reserved block refuses the file.
*   A selector has 1 to 63 characters from `a-z`, `0-9`, `.`, `_` and `-`, and starts with a letter or digit. Each part between its dots is a label of a DNS name, so `a.` and `s1-` are refused. The DNS name of its key, `<selector>._domainkey.<name>`, has at most 253 characters.
*   `[probe]` follows the rules of a `[[target]]`: `host`, `port` (default 22) and an `ssh-ed25519` `host_key`, parsed with the base design's `scope.rs` functions. The gateway connects to `host` as it connects to a target.
*   An unknown key, a duplicate domain, a bad value or a second `[probe]` makes the whole file invalid, as in the base design. The gateway reads the file at each request.

**Reserved blocks.** IPv4: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4 and 240.0.0.0/4. IPv6: ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 2001:db8::/32, 2002::/16, fc00::/7, fe80::/10, fec0::/10 and ff00::/8. An address in 64:ff9b::/96 or 64:ff9b:1::/48 (NAT64) or in 2002::/16 (6to4) can carry a private IPv4 address, so these blocks are in the list. A build with the Cargo feature `test-ranges` accepts 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, the three IPv4 documentation blocks and the IPv6 documentation block 2001:db8::/32, and never the others. "Test hooks" describes the feature.

### Host classes and the provider list

Each discovered host gets one class for each of its addresses, written in its `discovery` line:

| Class | When | Active checks |
| --- | --- | --- |
| `reserved` | The address is in a reserved block | Never |
| `third_party` | The address is in the provider list, or the CNAME chain of the name holds a suffix in the provider list or a name under it | Only with an override for that address |
| `declared` | The address is in a declared range of the domain | After confirmation of the host or the range |
| `unconfirmed` | Any other address | After confirmation of the host |

The classes are tested in this order, and the first that matches holds. An address in a declared range that is also in the provider list, or whose name has a CNAME to a provider suffix, is `third_party`. The gateway never puts a `third_party` address in a request or in the allowlist without an override. The probe checks the provider ranges itself, but it cannot see the CNAME part of the rule (G2).

The longest range that holds the address gives the provider, and the first provider by name when two have that range. When no range holds it, the longest suffix that matches a name of the chain gives the provider. Every known link of the chain counts, because a chain can pass through a name of the operator first. `crates/domain/src/classify.rs` holds the rule, and the run of `discover` uses it. The resolver gives only the first link of a chain. The run adds a later link when it also asked that name, so a chain that leaves the asked names is known only up to there.

**The provider list.** `checks-library/providers/` holds these files. Except for the two registry tables, each is UTF-8 text with one entry per line, a line feed after each line, no blank line and no comment, in the order given, so that `seawall-data providers`, the test list `range/domain/config/providers/` and `crates/domain/src/data.rs` share one grammar:

*   `ranges.txt`: `<range> <provider>`, one space apart. `<range>` is IPv4 or IPv6 in network form. `<provider>` is 1 to 32 characters from `a-z`, `0-9` and `-`. Sorted by family, address, prefix length and provider, each line once. No range overlaps a reserved block. The tool merges the ranges of one provider where they touch or overlap, which covers the same addresses in fewer lines. Built from the files that eight providers publish: AWS, Azure, Cloudflare, DigitalOcean, Fastly, GitHub, Google Cloud and Oracle Cloud (A3). [crates/data-tool/README.md](../../crates/data-tool/README.md) lists the address of each file. The file of Azure has no fixed address: the tool reads the download page that names it, and accepts only a file on `download.microsoft.com` with the known form of name. [checks-library/README.md](../../checks-library/README.md#provider-files) gives the reason.
*   `cname-suffixes.txt`: `<suffix> <provider>`, sorted by suffix, each suffix once, kept by hand. The tool checks it and never writes it. The first list: `github.io`, `azurewebsites.net`, `cloudapp.net`, `cloudapp.azure.com`, `trafficmanager.net`, `blob.core.windows.net`, `azureedge.net`, `cloudfront.net`, `amazonaws.com`, `elasticbeanstalk.com`, `herokuapp.com`, `herokudns.com`, `netlify.app`, `vercel.app`, `pages.dev`, `workers.dev`, `fastly.net`, `akamaiedge.net`, `akamaized.net`, `edgekey.net`, `edgesuite.net`, `myshopify.com`, `wpengine.com`, `squarespace.com`, `ghost.io`, `zendesk.com`, `readthedocs.io`, `gitbook.io`, `firebaseapp.com`, `web.app` and `appspot.com`.
*   `root-hints.txt`: `<name> <address>`, the root servers' names and their IPv4 and IPv6 addresses from IANA's `named.root`, sorted by name, then IPv4 before IPv6, then by address. `seawall-data providers` writes it from `named.root`.
*   `rdap-ipv4.json` and `rdap-ipv6.json`: IANA's RDAP bootstrap files, which name the registry for each address block, as IANA publishes them. A range in them can hold a reserved block, because IANA lists whole blocks. The class `reserved` comes first, so this changes no class.
*   `date`: one line `YYYY-MM-DD`, the UTC day on which the files were downloaded. The tool can also work from saved copies (`--offline`), and then writes the day that a file beside them gives. So old copies never look new, and the same copies give the same bytes on any day. The tool refuses a day after today.

The tool reads and checks every source before it writes a file. A source that fails or has another form stops the run, and the old list stays. It writes all files under temporary names first, then renames them. It renames `date` last, or first when the new day is before the day in the folder. So a list that is half new shows the older of the two days.

The tool runs before each release (Q8), on the machine of the person who prepares it. It is the only part of Seawall that asks these sources. The files are built into the gateway, `seawall-lookupd`, the command line and the probe. The gateway refuses an active run with `provider_list_stale`, and the probe refuses a session with the same reason, when `date` is more than 90 days before the current date. `seawall status` warns from day 60 on, with the date on which active runs stop. The list's date goes into each run's `intent` line. A new list reaches the probe only with a new `seawall-probe` binary, so `probe/install.md` says to upgrade the probe with the tool.

**RDAP and reverse names.** For each address that a passive run sees for the first time, `seawall-lookupd` finds the registry in the bootstrap file and fetches `<base>ip/<address>` (row T7), with a 10-second timeout and a 1 MiB limit. The most specific block of the file wins. An address in a reserved block, or in no block of the file, gives `no_registry` and sends nothing. The service keeps the network's `name` and the name of the first `registrant` entity that has one, cut to 256 characters. It removes control characters and characters that show nothing or change the order of the text, such as U+200B and U+202E, and then white space at either end. The gateway refuses a response that still has one of these. The service follows no redirect, because a redirect opens a request to a host that a server names. A registry that redirects to another one, as LACNIC does for Brazilian addresses, gives `http_<status>`. A failure leaves the owner `null` with `rdap_reason` `timeout`, `http_<status>`, `too_large`, `malformed`, `source_unavailable` or `no_registry`, or with the reason of a request that failed. The gateway also asks for the address's PTR record (row T4) and keeps the first name as `reverse`, or null. When that query fails, `reverse_reason` says why. The next runs keep both answers, and do not ask again. They ask again only after a reason that can pass: `time_limit`, `timeout`, `lookup_unavailable`, `lookup_bad_output`, `source_unavailable`, `servfail`, `http_429` or `http_5xx`. The gateway asks nothing about a reserved address, because the question names a private address to a server on the internet. The line then has `rdap_reason` `no_registry` and `reverse_reason` `address_reserved`. RDAP data and reverse names only help the approver decide. They decide nothing in Seawall.

### Runs

A run is a passive run or an active run. The gateway holds at most one run at a time, of either kind, and refuses a second request with `run_in_progress` and a `refusal` line, except the daily chain below. So the probe's limits hold across the timer and the manual commands, and two runs never test the same host at once.

*   A run request is checked, its `intent` line is written and flushed, and the gateway answers with the run id, without a wait for the first query. The run then goes on in the gateway, and the command line waits for its `outcome` line only with `--wait`.
*   A passive run checks the proof of each of its domains first and drops a domain that is lapsed or not proved, with a `refusal` line.
*   While the stop state is set, the gateway refuses every run with `stopped`. `seawall stop` during a run ends it: see "Stop" under "Probe protocol (part two)" for an active run and "Passive runs (part one)" for a passive run.
*   At start, the gateway writes an `outcome` line with state `unknown` for each run `intent` with no outcome. A run changes no target, so an `unknown` run outcome blocks nothing, unlike an `unknown` fix outcome in the base design.

**The daily chain.** `packaging/seawall-daily.timer` starts `seawall domain daily` once a day (`OnCalendar=*-*-* 01:00:00`, `RandomizedDelaySec=30m`, `Persistent=true`). The operation `domain_daily` starts a passive run of every domain of the scope file. When that run writes its `outcome` with state `completed`, the gateway starts an active run of every domain that has an authorisation and a confirmed host, with its own `intent` line whose `trigger` is `daily`. When another run is in progress at the timer's time, `domain_daily` writes its `intent` line at once with `queued_after` naming that run, answers `queued`, and starts when that run's `outcome` is written. Only the daily chain queues, and at most one. A gateway restart drops a queued chain, and its `intent` line gets `outcome` `unknown` at start, so the loss shows in the record. `seawall domain daily` exits 0 once the gateway accepted or queued the request, so the timer's unit never restarts for a finding.

**What the daily run does today.** Built is the proof check of the daily run. The timer, the command, the other steps of a passive run and the active run are not built yet.

*   Before it accepts a run, the gateway sends `end_run` with the new run id to the lookup service. That changes nothing there and sends no DNS query, so it only shows that the service answers. Without a good answer, the request is refused with `lookup_unavailable` or `lookup_bad_output`, and there is no `intent` line.
*   The run asks for the proof of each domain, one after the other, in the order of the scope file at the request. Each domain gets a `proof` line with action `daily`. A domain without a token, or whose lookup failed, gets a `refusal` line with action `domain_daily` instead, and the run goes on. A lapsed or not proved domain gets no `refusal` line yet, because no step follows its proof.
*   One daily run goes at a time and one more waits. The runs of `check` and `retest` are counted apart, so neither kind waits for the other. `domain_prove` is not a run: it has no run id, it never waits and the stop state does not refuse it.
*   `seawall stop` ends the running and the waiting run. The running one drops its open lookup and writes `outcome` `stopped`. Then the waiting one writes `outcome` `stopped` without a query, also when a `resume` came in between.
*   After its `outcome` line, the run sends `end_run` again, waits at most 5 seconds and ignores the answer. A stopped run does not send it.
*   `status` with the id of a daily run answers `unknown_run`. The record shows the run.
*   Every line of a run goes to the record that holds its `intent` line. When the record is missing at a write, or another one is in its place, the run ends with no further query and no `outcome` line, and the waiting run does not start. The gateway goes on. The next start on the record of the runs writes `unknown` for both.

**What `discover` does today.** Built are the proof check, the mail and DNS checks and the search for the hosts of one domain ("Passive runs (part one)", "What is built").

*   Before it accepts the run, the gateway sends `end_run` as for the daily run.
*   `discover` never waits for another run. While a `discover` or a daily run goes or waits, it is refused with `run_in_progress`. A `domain_daily` during a `discover` waits behind it.
*   The answer goes out before the first request of the run to the lookup service. The run starts its work when the gateway has sent the answer, also when the caller is gone. When that takes more than 120 seconds, the run ends `failed` without a query.
*   The proof check writes a `proof` line with action `before_run`. When it does not prove the domain, a `refusal` line with action `discover` follows. Its reason is `proof_lapsed` when this check made the domain lapse, and `not_proved` otherwise. A failed lookup of the proof gives only the `refusal` line, with the reason of the failure. In each of these cases the run has no `check` line and ends `completed`.
*   For the end of the run, `status`, a restart and a missing record, the rules of the daily run hold.

**Never a silent loss.** A planned check that did not run gets a line or a mark:

*   A host session that the probe refuses gets one `refusal` line, and the gateway writes a `not_checked` line with the probe's reason for each check of that session.
*   A host with no address to test ("Planning an active run") gets a `not_checked` line with `address_not_current` or `lookup_unavailable` for each planned check.
*   A refusal of a whole run, or of one domain of it, keeps its single `refusal` line. `seawall status` then marks each pair of that domain `overdue` once its latest line is more than 26 hours old, and shows the time of the last completed run of each kind at its top. The mark is computed from the record and adds no line.
*   After the last session of an active run, the gateway waits 5 minutes and runs once more each session whose checks ended `not_checked` with `busy` or `check_failed` with `unreachable`, unless the stop state is set. The new lines come later in the record, so `status` shows them.

#### Planning an active run

The gateway plans an active run before its `intent` line, from the record and one lookup of each host. The plan goes into the `intent` line, so the record shows what was asked and why.

1.  **Domains.** Each domain of the request, refused alone with one `refusal` line, in this order: `proof_lapsed`, `not_proved`, `lookup_unavailable`, `no_authorisation`, `authorisation_expired`, `authorisation_scope`, `probe_mismatch` (the domain's section of the allowlist differs), `no_confirmed_host`.
2.  **Hosts.** Each host of the domain that is confirmed by name, or whose latest `discovery` line lists an address inside a confirmed range, and is not `gone`.
3.  **Addresses.** The gateway sends one `resolve` request for `A`, `AAAA` and `CNAME` of each host (row T3). The addresses to test are those that resolve now and are confirmed for the host or lie in a confirmed range of the domain. Reserved addresses are dropped, and so are `third_party` addresses without an override. A confirmed address that no longer resolves is `not_current`: it is not tested, and `seawall status` marks the host's pairs with `address_not_current` and asks for a new confirmation. A resolving address that no approver confirmed is `new`: it is not tested, and `status` shows the count of such addresses. When the resolved set differs from the latest `discovery` line, the gateway writes a new `discovery` line with the source `planning`. So approvers widen the set of addresses, and DNS only narrows it. A name that answers with a different subset each time has its other addresses marked `not_current` for that run.
4.  **Checks.** Each active check file has an `applies` key: `any` (every host), `mx` (hosts that an MX record of the domain names in the latest passive run), `ns` (hosts that an NS record names) or `mta_sts` (the host `mta-sts.<domain>`, when the latest passive run found an `_mta-sts` record). A host proved by file, with no address in a confirmed range, gets only the five checks of step 11 of "Probe protocol (part two)". The `check` line of `mta-sts-policy` has the target `<domain>`, and the other active lines have `<domain>/<host>`.
5.  **Sessions.** One session for each host and at most 4 of its addresses, in address order. A host with more addresses gets several sessions, each called a part, such as `1/2` and `2/2`. A check of scope `domain` goes only into part 1.
6.  **Order.** Sessions with the most addresses start first, then by host name. At most `parallel_hosts` (from the probe's `hello`) run at once, and two sessions that share an address never run at once. A session whose address was swept earlier in the run gets that sweep's open ports in its `swept` field, so the address is swept once a run.
7.  **Wait time.** The gateway computes `wait_seconds` from the bound of "Capacity" plus 60 seconds and returns it with the run id. `--wait` uses it.

The `intent` line holds the plan: for each session the host, the addresses, the checks and the part, and for each host its `not_current` and `new` addresses.

### Passive runs (part one)

A passive run, started by `seawall discover <domain>` or by the daily chain for every domain, runs in the gateway, which sends every query through `seawall-lookupd`. For a DNS-proved domain, its steps are:

1.  **Proof.** The DNS proof check of "Ownership proof".
2.  **Apex and passive checks.** MX, NS, TXT and CAA at the apex, TXT at `_dmarc`, `_mta-sts`, each DKIM selector and the names that SPF records include or redirect to (row T3), then the outside checks of scope `domain` with `phase = "passive"`. They come first, so a cut later in the run leaves them whole.
3.  **Wildcard test.** A, AAAA and CNAME of one random label of 16 hexadecimal digits under the apex. When it resolves, the domain has wildcard DNS: the run records the answer, and a label of step 5 whose answer equals it is not a host. CT names stay hosts. "What is built" gives the exact rule.
4.  **CT search.** A `ct` request (rows T5 and T6): crt.sh (`https://crt.sh/?q=%25.<domain>&output=json`) with a 16 MiB limit, and then, only with `--certspotter`, Cert Spotter (`https://api.certspotter.com/v1/issuances?domain=<domain>&include_subdomains=true&expand=dns_names`), following its `after=<id>` pages, at most 10 pages of 16 MiB each, one at a time (assumption A4: both answer without a key, within these limits). Without `--certspotter`, Cert Spotter gets no request and its state is `off`, and crt.sh gets all that is left of the 80 seconds. With it, crt.sh gets at most 60 seconds, and always leaves 20 of the 80 seconds to Cert Spotter. When a wait has then used so much that fewer than 20 seconds are left, crt.sh gets no request and is `failed` with `timeout`. The service keeps the names under the domain, lower-cased, with a leading `*.` removed. The gateway marks a host that a `*.` name covers with `wildcard_certificate`: `wildcard_covers` of the parsed answer says so, also for a host that DNS or a label found. A failed source gives `state` `failed` with its reason and does not stop the other. The names of its earlier pages stay. A source cut by a limit gives `truncated` with the first limit reached: `names` (10,000 names), `pages` or `bytes` (a later page over 16 MiB). A first answer over 16 MiB gives no name, so the source is `failed` with `too_large`. After the limit of names, the pages go on: a name in the list still gets its second source. A page that then fails makes the source `failed`, and `truncated` is null.
5.  **Names.** The apex, each CT name and each label of `checks-library/outside/labels.txt` under the apex, and each host of the record that is not gone: A, AAAA and CNAME, at most 20 queries a second. Seawall tries no other names. The apex and the labels come first, then the CT names that are no host of the record, then the hosts of the record. So when the time runs out, the known hosts are the first to be left out. Steps 3 to 5 end 90 seconds before the 30 minutes do.
6.  **Classes, reverse names and RDAP.** Each address gets its class, and each new address a PTR query and an RDAP lookup ("Host classes and the provider list"). The last 90 seconds are for these questions alone, so names that use up their time leave room for about 90 owners in each run.
7.  **Discovery lines.** One `discovery` line for each host that is new or came back, whose addresses, classes, provider or CNAME changed, whose owner or reverse name was learnt after a failure, or that is no host any more (`gone: true`). A host also gets one line when the reason for a missing owner or reverse name changes from one that can pass to a final one, so that later runs do not ask again. A host also gets one line when a source gives its name for the first time, because step 3 needs the CT sources in the record, and when `wildcard_certificate` changes. `sources` keeps those of the last line, and a CT search that failed or was cut keeps the last `true` of `wildcard_certificate`. So a source that fails gives no line. An unchanged host gets no line, so a run of a stable domain adds few lines.
8.  **Host checks.** The outside checks of scope `host` with `phase = "passive"`, `cname-dangling`, on the answers of step 5. A host gets the check when it has a CNAME now, or had one in its last line. Any other host gets no `check` line, because 10,000 lines with `no_cname` in each run say nothing. The answer of the wildcard test gets the check by the same rule, with the target `<domain>/*.<domain>`, because its CNAME is that of every name without a record of its own. It has no `discovery` line, so the last `check` line of that target says whether it had a CNAME: every reason but `no_cname` counts as yes. The `check` line of a host comes before its `discovery` line. When the gateway ends between the two, the next run writes both again.

A file-proved domain gets the shorter run of "Passive runs and the proof method".

**What is built.** All steps are built for the run of `discover`, without the NS query of step 2, because no passive check reads NS. The daily run has only step 1, and its other steps are not built yet. So the `verify` texts of the passive check files name `seawall discover` until the daily run reads these records. The change that builds those steps for the daily run changes the texts too.

*   Each type of a name is a request of its own, because a type that fails also fails the other types of its request. At most 8 requests of a run are open at the same time, so a `domain_prove` beside the run still gets a connection. At most one of them is an `rdap` request, because the lookup service starts one a second, and several open ones can wait there past their time.
*   The names of the SPF records are asked in rounds, until `spf_names_needed` gives none.
*   The servers of a domain can contradict each other: one of the answers for TXT, MX and CAA at the apex says that the domain does not exist, and another one says that it does. Both answers are then `servfail`. So `spf-missing`, `spf-permissive`, `spf-lookup-limit`, `spoofing-risk`, `mta-sts-missing` and `caa-missing` are `check_failed`, and the other three checks keep their results.
*   TXT, MX and CAA at the apex are `resolve_agreed` requests. When two name servers of the domain hold different records of a type, each check that reads the type is `check_failed` with `servers_disagree`, and the run goes on. A name server without a usable answer fails these checks too, with the reason of its failure.
*   Every other question is a `resolve` request: those for `_dmarc`, `_mta-sts`, the DKIM selectors and the names of the SPF records, and those of the search for hosts, also about the apex. For these, the run takes the first usable answer.
*   The nine `check` lines of step 2 are written together after the last answer of that step, before step 3 starts.
*   The three types of a name are merged. A name is a host when one type gives an address or a CNAME, also when another type failed. A type that failed keeps the values of the last line. When A or AAAA shows that the name exists, a type that says that it does not exist failed with `servfail`. A CNAME answer without a CNAME shows it too. One with a CNAME does not, because A and AAAA then speak of the end of the alias. A name with a failed type counts as `unanswered`, and gets no line when no type shows a host and the record has none.
*   A host of the record is `gone` when its three types answered and show no address and no CNAME.
*   An address list that the resolver cut at 64 entries shows no address that is gone. The host keeps those of its last line, unless that line already has 64 or more addresses of the family. Then the line stays as it is.
*   A name equals the wildcard answer when both have the same CNAME, or when neither has one and the sets of addresses are equal. Two lists of one type that the resolver cut at 64 entries count as equal, because each can show another part of the same set. A type that failed is not compared. The apex is never compared. A name with the wildcard answer is a host only when a CT source names it, in this run or in its last line.
*   A host of the record with the wildcard answer is `gone` only when its three types answered, and when each CT source that was asked gave its whole answer. Without that, a name that is missing there says nothing.
*   When one type of the wildcard test fails, no new host comes from a label alone, and `wildcard_reason` has the reason.
*   A CNAME link of the last line stays while its own name has no good answer, so a fault of one name does not change the class of another host.
*   `cname-dangling` is `not_checked` with `no_cname` for a host that is `gone`, and for one whose CNAME query shows that the CNAME is removed, also when another type failed. When a type failed and the CNAME can still be there, the check is `check_failed` with the reason.
*   The gateway reads the hosts of the record at the start of step 3 and keeps nothing in memory between runs. A `discovery` line that it does not know ends the run `failed`, after the nine checks.
*   Known limits: a wildcard whose answer changes from query to query makes hosts of labels. A name whose servers give another part of a larger set of addresses each time changes in each run. In a domain with more names than the time allows, the last names in the order of step 5 can stay unasked in each run. A known host among them keeps its last line, also when it is gone. Questions about addresses that time out in each run can use up the last 90 seconds before later addresses get a question. When the gateway ends or a write fails between the two lines of a new host, its `cname-dangling` result has no `discovery` line. The next run writes both, but when the name is gone by then, no line closes a finding.

**Limits.** Each domain has at most 30 minutes for its questions, and the last 90 seconds of them are for step 6. The run then has at most 240 seconds to write the lines of steps 7 and 8, because each line waits for the disk. 10,000 new hosts that are all aliases need 20,000 lines, which took 90 to 100 seconds on a laptop. After the 240 seconds, no line of another host is written, also not after a stop. Such a run is `completed` with `truncated` `time`, and the next run writes what is missing. So `wait_seconds` of a `discover` is 1800 plus 240 plus 60. When the time for the questions runs out, the names not yet resolved are left out, a host of the record stays as it was, and the domain's entry in the `outcome` line has `truncated` `time`. A check that lacks one of its answers then is `check_failed` with `time_limit`, and the others keep their results. At 20 queries a second, 2,000 names cost about 6,000 queries, about 5 minutes. The cap of 10,000 names costs about 28 minutes: a run on the domain range took 1,689 seconds. The queries of one `resolve` follow each other, so the gateway reaches this rate only with several requests of the run at the same time. So 5 domains at the cap take about 2 hours and 21 minutes, and a day's chain that starts between 01:00 and 01:30 reaches its active run before 04:00.

**The `outcome` line of a passive run** holds, for each domain, `ct`: each source with `state`, `reason`, `truncated` and the count of names, `wildcard_dns` (null or the answer), `truncated` (null or `time`), `wildcard_reason` (null, or why the wildcard test has no result), and `hosts`: the counts of the hosts `found`, `new`, `changed` and `gone`, and of the names `unanswered`. They count what the search found, also when the time for the writes ended before each of these hosts had its line. A host that came back counts as `changed`. When the `ct` request itself fails, both sources are `failed` with its reason: `lookup_unavailable`, `lookup_bad_output` or `time_limit`. `seawall status` shows a failed or truncated source (not built yet). A source with the state `off` is neither: the line says that the service was not asked. `ct`, `wildcard_dns`, `wildcard_reason` and `hosts` are all null when the run had no search, when a stop or a failed write ended the search, and in the line that recovery writes. The host lines that such a run wrote are in the record with its run id. After a time cut the fields have their values.

**Stop.** `seawall stop` during a passive run: the gateway sends no further request to `seawall-lookupd`, closes the open request connections, which ends their queries, writes `not_checked` with `stopped` for each passive check of the run that has no line, and writes the run's `outcome` `stopped`. During the search for hosts, those are the `cname-dangling` checks of the hosts that have a CNAME in their last line, and of the wildcard when it had one. While the lines of the hosts are written, the gateway looks for a stop before the first line of each host. So a host whose `check` line is written still gets its `discovery` line, and no other host gets one after the stop. A stop that comes after the first line of the last host changes nothing: the run has all its lines and ends `completed`. A stop before the search has read the hosts of the record gives no line for a host. The daily chain then starts no active run.

The run sends no packet to any host of the domain except DNS queries to its authoritative servers. The DNS servers of the names in its SPF records, often those of a third party, get a TXT query for each name. The reverse DNS servers and the registry of each new address get a question about it. A passive run needs a proved domain that is not lapsed. It needs no authorisation, because it reads only public data and standard lookups.

### Outside checks

**Outside check files.** `checks-library/outside/<id>.toml` has these keys, and the loader refuses any other, at any level:

```toml
id = "dmarc-weak"          # 1 to 64 characters from a-z, 0-9 and "-", starting with a letter or digit. The file is <id>.toml
phase = "passive"          # passive (lookup service, part one) or active (probe, part two)
scope = "domain"           # domain: one result for the domain. host: one result per host
observe = "dmarc_policy"   # an observation of the closed list below
finding = ["none", "reject_partial", "quarantine_partial"]   # values that count as a finding
related_inside = ""        # optional: the id of an inside check
applies = ""               # active files only: any, mx, ns or mta_sts ("Planning an active run")
ports = []                 # active files only: the ports the check reads, each in ports.toml
paths = []                 # only for http_path: the paths it requests

[guidance]
title = "DMARC does not ask receivers to refuse spoofed mail"
change = "Publish {suggested} at _dmarc.{domain}."
breaks = "Mail that a service sends for the domain without SPF or DKIM alignment is quarantined or refused."
verify = "Run seawall discover {domain} again. It reads the DMARC record of {domain}."
not_checked = ""           # optional: text shown when the check is not_checked, with {reason}
```

*   `finding` is a non-empty subset of the observation's finding values. The other values give `clean`, apart from the values that the table marks "Not checked".
*   `related_inside` names an inside check. The loader takes the list of inside ids as a parameter. The gateway, the command line and the probe all take it from `checks::Library::built_in()` of the check library, and the loader refuses an id that is not among them.
*   An active file needs `applies` and a non-empty `ports`. A passive file has neither. The loader refuses a port that `ports.toml` does not list.
*   `guidance` texts are 1 to 1000 characters, and `not_checked` 0 to 1000. A placeholder is one of `{domain}`, `{host}`, `{address}`, `{port}`, `{value}`, `{evidence}`, `{suggested}` and `{reason}`. Any other text in braces refuses the file.
*   A `phase = "passive"` file needs an observation of the passive list, and an active file one of the active list.

**Observations.** The values are the closed list that the code of each observation returns. A value in the "Not checked" column gives `not_checked` with that value as the reason, never `clean`.

| Observation | Phase | Scope | Values | Not checked |
| --- | --- | --- | --- | --- |
| `spf_record` | passive | domain | `one`, `missing`, `multiple` | `file_proof_only` |
| `spf_all` | passive | domain | `fail` (`-all`), `softfail` (`~all`), `neutral` (`?all`), `pass` (`+all`, `all`, or an earlier term that lets every server pass), `no_all` | `no_spf`, `file_proof_only` |
| `spf_lookups` | passive | domain | `within_limit`, `over_limit` (more than 10 lookups, RFC 7208), `loop` | `no_spf`, `file_proof_only` |
| `dmarc_record` | passive | domain | `one`, `missing`, `multiple` | `file_proof_only` |
| `dmarc_policy` | passive | domain | `reject`, `quarantine`, `none`, `reject_partial`, `quarantine_partial` (`t=y`, or `pct` below 100) | `no_dmarc`, `file_proof_only` |
| `dkim_keys` | passive | domain | `strong`, `weak_rsa` (an RSA key below 2048 bits at a checked selector) | `no_selector`, `file_proof_only` |
| `mta_sts_record` | passive | domain | `present`, `missing` | `no_mx`, `file_proof_only` |
| `caa_record` | passive | domain | `present`, `missing` | `file_proof_only` |
| `spoofing_level` | passive | domain | `low`, `medium`, `high` | `file_proof_only` |
| `cname_target` | passive | host | `resolves`, `nxdomain` | `no_cname` |
| `tcp_open` | active | host | `none_open`, `open` (evidence: the open ports) | |
| `ssh_methods` | active | host | `key_only`, `password` (`password` or `keyboard-interactive` offered) | `no_ssh` |
| `tls_versions` | active | host | `current_only`, `old_accepted` (SSL 3.0, TLS 1.0 or TLS 1.1) | `no_tls` |
| `tls_weak_suites` | active | host | `none_weak`, `weak_accepted` (NULL, EXPORT, RC4, 3DES or anonymous suites) | `no_tls` |
| `tls_certificate` | active | host | `valid`, `expires_soon` (within 14 days), `expired`, `not_yet_valid`, `untrusted`, `name_mismatch` | `no_tls` |
| `http_headers` | active | host | `all_present`, `missing` (evidence: the missing names) | `no_https` |
| `http_path` | active | host | `absent`, `exposed` (evidence: the path, the port and the status code) | `no_http` |
| `starttls` | active | host | `offered_valid`, `not_offered`, `certificate_invalid` | `no_service`, `egress_port_blocked` (port 25 only) |
| `axfr` | active | host | `refused`, `allowed` | `not_a_server` |
| `mta_sts_policy` | active | domain | `valid`, `missing`, `invalid` | `no_record` |
| `nuclei_templates`  | active | host | `not_matched`, `matched` (evidence: template id, matcher, extracted version) | `nuclei_not_installed` |

`spf_all` gives the end of the policy that receivers apply. A record with `redirect=` and no `all` term takes the value of the record that `redirect=` names, and so on along the chain (RFC 7208, section 6.1). In a record with an `all` term, `redirect=` is ignored. The value is `no_all` in these cases:

*   The last record has neither.
*   A name in the chain does not have exactly one SPF record. The domain itself counts too.
*   The chain leads back to itself or has more than 10 links.
*   `redirect=` names no fixed DNS name, for example because it holds a macro other than `%{d}`. The evidence then says that the redirect was not followed.
*   A record in the chain has a syntax error. Receivers then answer `permerror` and apply no end (RFC 7208, section 4.6), so `-all` in such a record refuses nothing. A syntax error is an unknown term without `=`, a missing or extra argument, a bad address or prefix length, a bad name, a bad macro, a character outside printable ASCII, or a second `redirect=` or `exp=`.

The value is `pass`, whatever the end is, when a term before the end lets every server pass. The term has the qualifier `+` or none, and it is one of these:

*   A network `ip4:` or `ip6:` with the prefix length `/0`. It lets every server of one address family pass.
*   An `include:` of a record that lets every server pass: by its end, by such a network, or by a further `include:` or `redirect=`. Receivers get no pass from a record with a syntax error, or from a name without exactly one SPF record.

So `spf_all` reads the included records too, unless the end is `pass` already or the domain's own record is not valid. A failed answer for one of them gives `check_failed`. It reads no name that `spf_lookups` does not read, apart from the chain of `redirect=`. The order of the terms does not count, so a term that refuses the same servers earlier does not change the value.

The macro `%{d}` stands for the name whose record holds it (RFC 7208, section 7.2), so `%{d}` without a number, `r` or delimiters is replaced before a name is read. Every other macro in a name depends on the message or is not expanded.

A name in an SPF term must end in a macro, or in a dot and a top label with a letter or an inner hyphen (RFC 7208, section 7.1). So `a:192.0.2.1`, where `ip4:` is meant, and `a:localhost` are syntax errors. A name without a macro that has an empty label, a label of more than 63 characters or more than 253 characters counts as one too. The RFC leaves that case open, and some receivers answer `permerror`. A `%` must start a macro of section 7.1, in every modifier too. The macro letters `c`, `r` and `t` are valid only in the text of an explanation (section 7.2), which Seawall does not read.

The code behind these rules is `crates/domain/src/mail.rs`. It is pure: it sends no query and takes DNS answers that are already parsed.

**SPF lookups.** `spf_lookups` counts `include`, `a`, `mx`, `ptr`, `exists` and `redirect=`, over the record and every record that it includes or redirects to. Terms after `all` do not count, and neither does `redirect=` in a record with `all`.

*   The walk goes level by level. It reads each record of a level to its end and stops after the level in which the count goes over 10.
*   A name that is already on its own path is a `loop`. A name on two paths counts twice and is no loop. `loop` holds before `over_limit`.
*   Each of several SPF records of the domain is counted on its own, and the worst value holds.
*   A name without exactly one SPF record adds only the lookup of the term that names it. In a record with a syntax error, the known terms count.
*   A name with a macro other than `%{d}`, or one that is no DNS name, counts as one lookup and is not followed. The evidence names it.
*   `spf_names_needed` says which names are still missing. The caller asks for their TXT records and calls it again until the list is empty. Row T3 of "Outbound traffic" gives the bounds.

**Known limits of the SPF rules.** Receivers answer `permerror` for an `include` of a name without an SPF record, with several, or with a syntax error in its record, also deeper in the includes. No value says so, so `spf_all` can be `fail` and the spoofing level `low` for such a record. Not counted are the lookups in the records of an included name that has several, the limit on lookups without an answer, and the limits on the MX and PTR names of one term. Lookups behind a name with a macro other than `%{d}` are not seen. Some terms that let every server pass are not seen either:

*   Ranges that cover every address only together, such as two with the prefix length `/1`.
*   `a` or `mx` with the prefix length `/0`, and `exists` of a fixed name, because they depend on address records that the rules do not read.
*   An `include:` behind a name with a macro other than `%{d}`, or behind the lookup limit. In the second case `spf_lookups` is `over_limit`.

A term with the qualifier `?` that matches every server is not seen, so the value can be `fail` where receivers answer `neutral`.

**DMARC policy.** A record counts when its first tag is `v=DMARC1`. The policy follows RFC 9989, and RFC 7489 only for `pct`, which RFC 9989 removed and a receiver can still apply.

*   The value is `none` when receivers can apply no policy: `p=none`, several records, a missing or unknown `p`, an unknown `sp` or `np`, or a tag that occurs twice. A record with whitespace before `v` gives `none` too: the grammar has none there (section 4.8), and receivers can differ. `dmarc_record` still counts it.
*   `t=y` asks receivers to apply the policy one level lower. So it gives `reject_partial` or `quarantine_partial`, as `pct` below 100 does. For receivers that follow RFC 9989, `p=quarantine` with `t=y` has the effect of `p=none`, so the spoofing level is then `high`.
*   An unknown `t`, and a `pct` that is not a number from 0 to 100, count as absent.

**DKIM keys.** `dkim_keys` reads RSA and Ed25519 keys. The size of an RSA key is the bit length of its modulus, and an Ed25519 key is never weak. A revoked key (an empty `p`), a key of another type and a malformed record count as no key.

**MTA-STS, CAA and aliases.** `mta_sts_record` gives `no_mx` when the domain has no MX record, or only the null MX of RFC 7505. The `_mta-sts` answer is then not read. `present` needs exactly one record that starts with `v=STSv1;` and follows the grammar of RFC 8461, section 3.1, to its end, because senders ignore a record with a syntax error anywhere. Each part after the version is `name=value`, without whitespace around the `=` or in the value. Exactly one part is an `id`, of 1 to 32 letters and digits. Whitespace is valid only beside a `;`, and one `;` can end the record. Any other record is `missing`. Any CAA record of the domain counts as `present`, also a set without the tag `issue`. `cname_target` is `nxdomain` when the end of the host's alias chain does not exist.

**Failed and cut answers.** A DNS answer that failed gives `check_failed` with its reason, never a value. That holds for each answer that an observation reads, also when another answer already shows a weakness. `spoofing_level` reads every answer that `dmarc_policy`, `spf_all` and `spf_lookups` read. A TXT list that the resolver cut to 64 entries, and a TXT record that it can have cut at 4 KiB, give `check_failed` with `limit`. For MX and CAA one record is enough, so a cut list counts.

**Evidence.** SPF and DMARC give each record that was read, with its name, those of the domain first. DKIM gives the selector and the size or the type of the key, and for `weak_rsa` only the weak keys. Control characters, and characters that hide or move text, become U+FFFD. All entries of a result have at most 4 KiB, and an entry that does not fit is left out.

`dmarc_record` and `caa_record` read the records of the domain itself, not those of its parent domains. A domain of the scope file can be a subdomain, where a DMARC record of the organizational domain (RFC 9989, section 4.10) or a CAA record of a parent name (RFC 8659, section 3) already applies. So the cards of `dmarc-missing` and `caa-missing` say to read the parent domains first, and the card of `dmarc-missing` says not to publish a weaker policy than theirs.

**State of a check line.** A line holds one result for each address and port it read. Its state is `finding` when any result is a finding, else `check_failed` when any result failed, else `not_checked` when any result is not checked, else `clean`. So a line is `clean` only when every result is clean. A result that the probe or `seawall-lookupd` did not read, such as a timeout of every DNS server or a connection reset during a handshake, is `check_failed` with a reason of "Reasons".

**Port 25 from the probe.** Many hosting providers block outbound TCP port 25. The probe tests it with the `[[smtp]]` entries of `egress.toml` (row T14) and reports `port25` (`open`, `blocked` or `unknown`) in `hello`. While it is not `open`, every port-25 result of `smtp-starttls` is `not_checked` with `egress_port_blocked`, so the check line is never `clean` for a port the probe cannot reach. The guidance card says that the probe's provider blocks the port and points to the step of `probe/install.md` that asks the provider to lift the block. `seawall probe check` prints the state.

**The spoofing level.** The first rule that matches gives the level, so every combination has one:

1.  `high`: no DMARC record, more than one, the policy `none`, or `p=quarantine` with `t=y`.
2.  `medium`: `p=quarantine`. Or `p=reject` with `t=y`. Or `pct` below 100. Or SPF missing, more than one SPF record, permissive (`pass`, `neutral`, `no_all`), `over_limit` or `loop`. Or a subdomain policy `sp=none` or `np=none`. With `np=none`, anyone can send mail from a subdomain that does not exist.
3.  `low`: both records are valid. The one DMARC record has `p=reject` for all mail, without `t=y`, `pct` below 100, `sp=none` or `np=none`. The one SPF record ends in `-all` or `~all` within the lookup limit.

The level reads only the DMARC record of the domain itself, like `dmarc_record`. The policy of a parent domain can already apply to a subdomain without a record of its own, and the level is then still `high`. The card of `spoofing-risk` says so.

`spoofing-risk` summarises the other mail findings. Its guidance card lists the findings of the same run that set the level, and `seawall status` shows it after them as the domain's summary, so one weakness is fixed once.

**The outside checks of domain assessment.**

| Check id | Phase | Observation | Finding values | Ports | Applies | Related inside check |
| --- | --- | --- | --- | --- | --- | --- |
| `spf-missing` | passive | `spf_record` | `missing`, `multiple` | | | |
| `spf-permissive` | passive | `spf_all` | `pass`, `neutral`, `no_all` | | | |
| `spf-lookup-limit` | passive | `spf_lookups` | `over_limit`, `loop` | | | |
| `dmarc-missing` | passive | `dmarc_record` | `missing`, `multiple` | | | |
| `dmarc-weak` | passive | `dmarc_policy` | `none`, `reject_partial`, `quarantine_partial` | | | |
| `dkim-weak` | passive | `dkim_keys` | `weak_rsa` | | | |
| `mta-sts-missing` | passive | `mta_sts_record` | `missing` | | | |
| `caa-missing` | passive | `caa_record` | `missing` | | | |
| `spoofing-risk` | passive | `spoofing_level` | `high`, `medium` | | | |
| `cname-dangling` | passive | `cname_target` | `nxdomain` | | | |
| `port-exposed` | active | `tcp_open` | `open` | the 35 `finding` ports | `any` | `management-port-public` |
| `ssh-auth-methods` | active | `ssh_methods` | `password` | 22, 2222 | `any` | `ssh-password-login` |
| `tls-old-protocol` | active | `tls_versions` | `old_accepted` | 443, 465, 993, 995, 8443 | `any` | |
| `tls-weak-cipher` | active | `tls_weak_suites` | `weak_accepted` | 443, 465, 993, 995, 8443 | `any` | |
| `tls-certificate` | active | `tls_certificate` | `expires_soon`, `expired`, `not_yet_valid`, `untrusted`, `name_mismatch` | 443, 465, 993, 995, 8443 | `any` | |
| `http-security-headers` | active | `http_headers` | `missing` | 443, 8443 | `any` | |
| `exposed-file` | active | `http_path` | `exposed` | 80, 443, 8080, 8443 | `any` | |
| `smtp-starttls` | active | `starttls` | `not_offered`, `certificate_invalid` | 25, 587 | `any` | |
| `mail-access-starttls` | active | `starttls` | `not_offered`, `certificate_invalid` | 110, 143 | `any` | |
| `dns-zone-transfer` | active | `axfr` | `allowed` | 53 | `ns` | |
| `mta-sts-policy` | active | `mta_sts_policy` | `missing`, `invalid` | 443 | `mta_sts` | |
| `admin-panel-exposed`  | active | `nuclei_templates` | `matched` | 80, 443, 8080, 8443 | `any` | |
| `default-page`  | active | `nuclei_templates` | `matched` | 80, 443, 8080, 8443 | `any` | |
| `known-version`  | active | `nuclei_templates` | `matched` | 80, 443, 8080, 8443 | `any` | `package-below-fixed` |

The inside ids `management-port-public`, `ssh-password-login` and `package-below-fixed` are those of the base design, which the check library keeps.

**Port list.** `checks-library/outside/ports.toml` lists every port the probe connects to, each with a service name and a role. Ports with the role `finding` are the ports of `port-exposed`. Each port with the role `observe` is read by at least one other check, as the table above shows, and is never a finding of `port-exposed`. The loader refuses an `observe` port that no check file reads.

*   `finding`, remote access and administration: 21 (FTP), 22 (SSH), 23 (Telnet), 135 (MSRPC), 139 (NetBIOS), 445 (SMB), 2082, 2083, 2086 and 2087 (cPanel and WHM), 2222 (SSH), 3389 (RDP), 5900 (VNC), 5985 and 5986 (WinRM), 8291 (Winbox), 10000 (Webmin).
*   `finding`, databases and caches: 1433 (SQL Server), 1521 (Oracle), 3306 (MySQL), 5432 (PostgreSQL), 5984 (CouchDB), 6379 (Redis), 9042 (Cassandra), 9200 (Elasticsearch), 11211 (Memcached), 27017 (MongoDB).
*   `finding`, container and cluster management: 2375 and 2376 (Docker), 5601 (Kibana), 6443 (Kubernetes API), 8500 (Consul), 9090 (Prometheus), 10250 (kubelet), 15672 (RabbitMQ management).
*   `observe`: 25 (SMTP), 53 (DNS), 80 (HTTP), 110 (POP3), 143 (IMAP), 443 (HTTPS), 465 (SMTPS), 587 (submission), 993 (IMAPS), 995 (POP3S), 8080 (HTTP) and 8443 (HTTPS).

That is 47 ports: 35 `finding` and 12 `observe` (assumption A5: these cover the services that the owner names. The list grows through reviewed changes, each of which updates row T15 and "Capacity"). Every open port of role `finding` is a finding unless an approver recorded an exception for that host and port (Q11, "Port exceptions").

**Labels.** `checks-library/outside/labels.txt` holds these 50 labels, one a line: `www`, `mail`, `smtp`, `imap`, `pop`, `webmail`, `mx`, `ns1`, `ns2`, `vpn`, `remote`, `rdp`, `citrix`, `owa`, `exchange`, `autodiscover`, `portal`, `intranet`, `extranet`, `admin`, `login`, `sso`, `auth`, `api`, `app`, `apps`, `dev`, `test`, `staging`, `stage`, `beta`, `demo`, `old`, `new`, `backup`, `git`, `gitlab`, `jenkins`, `ci`, `jira`, `wiki`, `confluence`, `docs`, `files`, `ftp`, `sftp`, `cloud`, `shop`, `blog` and `status`.

**DKIM selectors.** `checks-library/outside/dkim-selectors.txt` holds these 20, one a line: `default`, `selector1`, `selector2`, `google`, `k1`, `k2`, `s1`, `s2`, `dkim`, `mail`, `smtp`, `mx`, `key1`, `key2`, `sig1`, `mandrill`, `mailjet`, `everlytickey1`, `zoho` and `protonmail`. The domain's `dkim_selectors` add to them. A domain with no key at any selector gives `not_checked` with `no_selector`, never `clean`, because Seawall cannot list all selectors.

#### Exposed files

`exposed-file` requests these paths on each of its ports that the sweep found open: HTTP on 80 and 8080, HTTPS on 443 and 8443, with no redirect, and reads at most 4 KiB of each body. A path is `exposed` only when the status is 200 and the body matches the path's rule, so a page that answers 200 for every path is not a finding:

| Path | Rule |
| --- | --- |
| `/.git/HEAD` | The body starts with `ref: refs/` or is 40 hexadecimal digits |
| `/.git/config` | The body has a line `[core]` |
| `/.env` | The `Content-Type` is not `text/html`, and a line matches `^[A-Z_][A-Z0-9_]*=` |
| `/.svn/entries` | The first line is a number or starts with `<?xml` |
| `/.DS_Store` | The body starts with the bytes `00 00 00 01 42 75 64 31` |

The record holds the path, the port, the status code and the rule that matched, never the body.

### Guidance cards and status

`seawall guidance` reads only the record. `seawall status` reads the record and the target names of the scope file, as in the base design. What else they need from the scope file reaches the record through the gateway: each run's `intent` line holds `scope_domains`, the domains of the scope file at that time, and each outside `check` line holds `scope_target`, the name of the base design's target whose `host` equals the finding's host name or one of its addresses, or null.

**Guidance card.** `seawall guidance <target> <check>` prints the card of the latest run's lines of that pair: the title, what was observed (the values and evidence of the results, with address and port), the `change`, `breaks` and `verify` texts with their placeholders filled, the `not_checked` text when the state is `not_checked`, and the time of the lines. `{suggested}` is computed for three checks: a DMARC record with `p=quarantine` and the domain's current `rua` for `dmarc-weak` and `dmarc-missing`, and an SPF record that ends in `-all` with the current mechanisms for `spf-permissive`. When the record has `redirect=` and no `all` term, that SPF record names the target with `include:` in place of `redirect=`, because receivers ignore `redirect=` in a record with an `all` term. For `dmarc-weak`, `{suggested}` is only for a record with `p=none` or without a valid `p`. The card says to keep `p=reject` or `p=quarantine`, so it never lowers a policy. When the check file has `related_inside`, the card names that inside check. When the line has a `scope_target`, the card names it and the command `seawall check --target <name>`. No plan is created.

**Identity of an outside finding.** The `target` of an outside `check` line is `<domain>` for a check of scope `domain` and `<domain>/<host>` for a check of scope `host`. `seawall status` keeps, for each pair of target and check id, the lines of the latest run that wrote one, and folds them with the rule of "State of a check line": a host tested in several parts, or with gateway-written `not_checked` lines, has one state. A finding closes when a later run's lines of the pair are `clean`.

**Stale and overdue marks.** `seawall status` marks a pair, without a new record line, when:

*   its domain is lapsed (`proof_lapsed`);
*   its host is gone (`host_gone`);
*   its host is no longer confirmed (`not_confirmed`, active checks only);
*   a confirmed address of its host no longer resolves (`address_not_current`, from the latest `intent`);
*   its domain is not in the latest `scope_domains` (`not_in_scope`);
*   its latest line is more than 26 hours old while its domain is in scope (`overdue`).

**The top of `seawall status`.** Before the pairs, it prints the time of the last completed passive run and of the last completed active run, the count of `new` addresses that wait for a confirmation, a warning when the provider list is 60 or more days old, an authorisation that expires within 30 days, and, when the probe's installed allowlist differs from the record for any domain, the line `allowlist: out of date since <time>, decisions not installed: <n>`. That line makes `seawall status` exit 1. "The probe (part two)" says how the time and the count are found.

#### Port exceptions

`seawall domain except <domain> <host> <port> --reason <text>`, by an approver, records that a port of role `finding` is meant to be open on that host (Q11). The approver signs the domain's new state with an `except` line ("Signed domain decisions"), and the gateway writes an `approval` line with action `port_exception`. `seawall domain except <domain> <host> <port> --remove` writes one with `"remove":true`. The probe still connects to the port and reports it, and `ssh-auth-methods` still checks an excepted SSH port. `seawall status` shows a `port-exposed` result of an excepted host and port as `excepted`, with the reason and the approver. A `port-exposed` line whose only findings are excepted shows as `clean (excepted)` and counts as clean for the exit code. The guidance card names the exception. An exception holds until an approver removes it, or until the host is `host_gone` or `not_confirmed`. A later confirmation does not bring it back.

### The probe (part two)

**Install.** `probe/install.md` (created) gives the operator's steps on a Debian 13 or Ubuntu 24.04 machine outside their network. The machine runs nothing else that the operator cares about (assumption A6: a rented virtual machine with 1 vCPU and 1 GiB of memory).

*   A system account `seawall-probe` with home `/var/lib/seawall-probe`, shell `/bin/sh` and no sudo rule. The probe needs no root: it connects with ordinary TCP sockets, not raw packets.
*   `/var/lib/seawall-probe/.ssh/authorized_keys` with one line: `restrict,command="/usr/local/bin/seawall-probe serve" ssh-ed25519 <key> seawall-probe`, from the tool machine's `/var/lib/seawall/keys/probe.pub`.
*   `/etc/ssh/sshd_config.d/seawall-probe.conf` with `Match User seawall-probe`, `ClientAliveInterval 5` and `ClientAliveCountMax 2`, so sshd ends a session whose client vanished within 15 seconds (assumption A7: both keywords are allowed in a `Match` block).
*   `/usr/local/bin/seawall-probe`, root, 0755. It is built on the tool's machine with `cargo build --release --locked -p probe`, copied with `scp`, and its SHA-256 compared with `sha256sum` on both machines. The probe is upgraded with the tool, because the provider list and the check data are built into it.
*   `/etc/seawall-probe/allowlist.toml`, `/etc/seawall-probe/approvers`, `/etc/seawall-probe/limits.toml` and `/etc/seawall-probe/egress.toml`, root, 0644. `/etc/seawall-probe/` is root, 0755, so the probe account cannot change them.
*   `/var/lib/seawall-probe/slots/`, `/var/lib/seawall-probe/addresses/`, `/var/lib/seawall-probe/seen/`, `/var/lib/seawall-probe/egress.json` and `/var/lib/seawall-probe/proof.json`, owned by the account: the session slots, the address locks, the highest domain states seen, the last check of the probe's own address and the kept proof results.
*   A step that checks outbound port 25 with `seawall probe check`, and, when it is `blocked`, asks the hosting provider to lift the block through the provider's own support process. Until it is lifted, `smtp-starttls` gives `egress_port_blocked` for port 25.
*   `/opt/seawall-probe/nuclei` and `/opt/seawall-probe/templates/`, root, read-only for the account, at the versions and SHA-256 values of the template set, and a check that the machine allows unprivileged user namespaces and has `/usr/bin/unshare` (util-linux) and `/usr/sbin/ip` (iproute2).

The provider list, the check files, the port list, the root hints and the nuclei template set are built into `seawall-probe`, so a new list reaches the probe with a new binary. The operator removes the probe with the commands that `seawall uninstall` prints.

**The probe allowlist.** `seawall probe allowlist` prints the file from the record and the SHA-256 of its bytes. The operator reads it, copies it to the probe machine and installs it as root. One function in `crates/domain/src/allowlist.rs` renders it for the gateway and the command line, from the latest signed state of each domain in the record, in the byte order of the domain names, so the same decisions always give the same bytes. The rendering and the reading of the file are built, and the command is not built yet. The file has this form:

```toml
version = 2

[[domain]]
name = "example.org"
key_id = "alice"
state = '''
seawall-domain 1
domain example.org
seq 7
prev <64 hex digits>
action confirm
approver alice
signed-at 2027-01-15T10:02:11Z
probe-host-key SHA256:<43 base64 characters>
proof dns <64 hex digits> -
authorisation <64 hex digits> 2027-06-30 PT,DE
signed-by Jane Doe, CTO of Example Lda
probe-addresses 203.0.113.5
not-after 2027-06-30T23:59:59Z
revoked no
range 192.0.2.0/28
confirmed-range 192.0.2.0/28
host www.example.org 192.0.2.10 2001:db8::10
override shop.example.org 198.51.100.7 examplecloud ExampleCloud's testing policy allows tests of a customer's own instances
end
'''
signature = '''
-----BEGIN SSH SIGNATURE-----
<base64 lines>
-----END SSH SIGNATURE-----
'''
```

`state` and `signature` are TOML literal strings, so the probe reads their bytes without escapes: the state is the string's bytes, which end in the line feed after `end`. `decision.rs` refuses three single quotes in a row, in a reason with `bad_reason` and in the signer text with `bad_terms`, so a state always fits. The file is the version line, one empty line and the sections, with no empty line between them. An empty line there belongs to the section before it, so the hash of that section changes when a domain comes after it. With no domain, the file is the version line and the empty line. The file carries every approver decision that limits the probe, as the domain's latest signed state ("Signed domain decisions"). A domain whose latest state is revoked stays in the file with `revoked yes`, and a domain with no authorisation is left out. The probe uses only what a state that passes every check of step 8 holds. Before the rendering, the library checks the chain of each domain: the first state has `seq` 1, and each later one has the next `seq` and the SHA-256 of the state before it as its `prev`. A state that does not follow is an error, and its caller renders no file, so an older state never takes the place of the latest one. The library also checks that each signature is an `SSHSIG` armor. It does not verify it. The example uses documentation addresses, which a probe accepts only in a build with `test-ranges`.

**One domain at a time.** A domain's section is the bytes from its `[[domain]]` line up to the next `[[domain]]` line or the end of the file. `hello` reports the SHA-256 of each installed section in `allowlist_domains`, and the gateway computes the same from the record. The library reads the file one section at a time: it cuts the text at each line that is exactly `[[domain]]` and parses each piece alone, so the bytes that are hashed are the bytes that are parsed. A section without its `key_id`, `state` or `signature` refuses only its domain, at step 8 of "Probe protocol (part two)". The whole file is invalid (`allowlist_invalid`) when it is not UTF-8 or not TOML, has another version, an unknown or repeated key or a value of another type, or when a section has no valid domain name or a domain comes twice. Sections in another order, comments and other TOML spellings inside a section are read, but they change the hash of the section. Only a domain whose section differs is refused, with `probe_mismatch` and the part `allowlist`, and the other domains run. A new host whose addresses all lie in a confirmed range needs no reinstall, because the section lists the range, not the host.

**Reviewing a new file.** Every `hello` that the gateway receives goes into the record, in a `probe_check` line or a run's `intent` line, so the record holds the installed section hashes over time. For each domain whose section differs, `seawall probe allowlist` looks for the latest record state whose rendered section had the installed hash. It prints the approval lines of the domain recorded after that state, each with its approver, `seq` and time, and the entries that the new section adds and removes compared with that state, or `never installed` when no state matches. An entry is a line of the state from `probe-host-key` to the last `except` line, and a `host` line gives one entry for each of its addresses, so an added address stands alone. The lines before `probe-host-key` change with every decision and are no entries. The search is built in `crates/domain/src/allowlist.rs`. The command and the `status` line are not built yet. `seawall status` takes its line `allowlist: out of date since <time>, decisions not installed: <n>` from the same search. `probe/install.md` tells the operator to check each added host, address, range and override against its approver before installing. The probe refuses any state that an enrolled approver did not sign, so this review guards against an approver's mistake and against an older signed state, not against a forged one.

**The limits file.** `/etc/seawall-probe/limits.toml` holds the probe's limits, with every key. The probe uses these values and the gateway sends none. The probe refuses a file with a missing key or a value outside its bounds, with `limits_invalid`.

| Key | Meaning | Default | Bounds |
| --- | --- | --- | --- |
| `connections_per_second` | New TCP connections a second to one address | 5 | 1 to 20 |
| `open_connections` | Completed TCP connections open to one address at once. Sweep connects that wait for an answer do not count. There are at most `connections_per_second` times `sweep_timeout_seconds` of those, 5 at the defaults | 2 | 1 to 8 |
| `http_requests_per_second` | HTTP requests a second to one address | 2 | 1 to 10 |
| `dns_queries_per_second` | DNS queries a second of one session, the proof's included | 10 | 1 to 50 |
| `sweep_timeout_seconds` | Time for one TCP connect of the sweep | 1 | 1 to 3 |
| `connect_timeout_seconds` | Time for one TCP connect of the other checks | 3 | 1 to 10 |
| `io_timeout_seconds` | Time to wait for each read: a TLS handshake message, an HTTP answer's head and each part of its body, a mail server's line, an SSH message and an AXFR message | 5 | 1 to 30 |
| `address_seconds` | Time for each address of a session. A session of n addresses ends after n times this value | 80 | 30 to 600 |
| `parallel_hosts` | Sessions at once | 10 | 1 to 20 |
| `total_per_second` | New TCP connections, DNS queries and HTTP requests a second, all sessions together | 50 | 5 to 200 |

Each operation of a check ends within `connect_timeout_seconds` plus twice `io_timeout_seconds`, 13 seconds at the defaults. The defaults are assumptions (A8) that a run on the domain range measures on the domain range: the measured rates stay within the limits of this table. Part two adds `nuclei_seconds` ("Nuclei in the probe (part two)").

**Sessions in parallel.** Each session takes one of `parallel_hosts` slots, a file under `/var/lib/seawall-probe/slots/` that it holds with an exclusive lock (`std::fs::File::try_lock`) until it exits, so the kernel frees the slot of a session that dies. It also locks a file for each of its addresses under `/var/lib/seawall-probe/addresses/`. A request when every slot is taken, or when another session holds one of its addresses, is refused with `busy`. So the limits for an address hold even when a compromised gateway sends two names of one machine at once. Each session gets `total_per_second` divided by `parallel_hosts` as its share of new connections, DNS queries and HTTP requests a second, on top of the limits for each address, so all sessions together stay under the total without talking to each other. With the defaults, the share is 5 a second. The total counts what the probe starts. The packets that the kernel sends for it (handshakes, retransmissions, closes) follow from it, and a run on the domain range measures them on the capture.

**Back-off.** The probe stops testing an address for the rest of the session when it gives 3 connect timeouts in a row after it answered before, or an HTTP 429 or 503. Its remaining results are `check_failed` with `backed_off`, and the next daily run tries again.

#### The probe's own address

The authorisation names the probe's public addresses, and a target's owner sees the probe's traffic come from one of them. So before it tests, the probe finds the address its traffic leaves from, by two independent methods listed in `/etc/seawall-probe/egress.toml` (from `probe/egress.toml`, root, 0644). The same file names the servers of the port-25 test:

```toml
version = 1

[[dns]]
operator = "Google"
server = "216.239.32.10"            # ns1.google.com, asked directly
name = "o-o.myaddr.l.google.com"
type = "TXT"

[[dns]]
operator = "OpenDNS"
server = "208.67.222.222"           # resolver1.opendns.com
name = "myip.opendns.com"
type = "A"

[[https]]
operator = "Amazon"
url = "https://checkip.amazonaws.com/"

[[https]]
operator = "ipify"
url = "https://api.ipify.org/"

[[smtp]]
operator = "Google"
name = "gmail-smtp-in.l.google.com"

[[smtp]]
operator = "Yahoo"
name = "mta5.am0.yahoodns.net"
```

*   A DNS entry is one query of `type` for `name` to the address `server`, whose answer is the address the query came from. An HTTPS entry is one GET of `url`, whose body is that address. The probe resolves the echo's name with its own resolver from the root servers, connects only to the addresses it resolved, validates the certificate against the system's root certificates, follows no redirect and reads at most 256 bytes.
*   The probe asks the DNS entries in order until one answers, then the HTTPS entries of another operator in order until one answers. The address is known when both answers are the same address. When they differ, or no such pair answers within 10 seconds, it is unknown.
*   It checks each address family that the session's addresses use, over that family. The shipped file holds IPv4 entries. Part two adds IPv6 entries after one query to each (assumption A16).
*   **Port 25.** With each check of its address, the probe connects to port 25 of the `[[smtp]]` entries in order, by the addresses its resolver gives, until one connection completes, and closes it at once with nothing sent. `port25` is `open` when one completes within 10 seconds, `blocked` when every entry times out, and `unknown` otherwise.
*   The probe keeps the result with its time and the run id in `/var/lib/seawall-probe/egress.json`, under an exclusive lock. It checks again at the start of a session when the run id differs from the kept one, or when the kept result is more than 15 minutes old. So the address is checked before each run, and every 15 minutes during a long run. The `accepted` line of each session carries the kept address and its check time, and the gateway copies them into each `check` line of the session, so a change of address during a run shows in the record.
*   A session whose address is unknown is refused with `egress_unknown`. A session whose address is not in the domain's `probe_addresses` is refused with `probe_address_mismatch`, naming the found address. Both come before any check traffic and before the probe's proof check.

### Probe protocol (part two)

`seawall-probe serve` reads one JSON request line of at most 64 KiB from standard input and answers with JSON lines on standard output, with the bounded line reader of `crates/domain/src/line.rs`. After the request it keeps reading standard input only to see its end. The gateway opens one SSH session for each request, with the probe's host key pinned as for targets. The request and response types, their limits and the rules for one line are built in `crates/domain/src/protocol.rs`, which the gateway and the probe share. The probe and the gateway's client are not built yet.

Each side refuses a line with an unknown key at any level, except inside `evidence`, whose keys are free. The keys of `allowlist_domains` and `allowlist_refused` are DNS names. A key that can be null must still be there. Each side also checks a line before it writes it, so it writes none that breaks a rule of the messages. The gateway also compares each answer with its request. The library judges one line at a time. The rules over a whole session ("What the gateway accepts") belong to the gateway's client.

**`hello`.** Request `{"op":"hello"}`. One response line, then exit 0:

```json
{"type":"hello","protocol":1,"data_sha256":"<hex>","allowlist_sha256":"<hex or null>","allowlist_domains":{"example.org":"<hex>"},"allowlist_refused":{},"allowlist_error":null,"limits":{"connections_per_second":5,"open_connections":2,"http_requests_per_second":2,"dns_queries_per_second":10,"sweep_timeout_seconds":1,"connect_timeout_seconds":3,"io_timeout_seconds":5,"address_seconds":80,"parallel_hosts":10,"total_per_second":50},"limits_error":null,"egress":{"address":"<address or null>","checked":"<time or null>"},"egress_error":null,"port25":"open","provider_list_date":"2026-12-18","stopped":false,"test_ranges":false,"nuclei_isolation":null}
```

*   `protocol` is the probe protocol version, 1 in domain assessment. The gateway reads it before the other keys, because a probe of another version can have other keys. Another version is `probe_mismatch` with the part `protocol`, not bad output.
*   `data_sha256` is the SHA-256 of the data in use: the outside check files, the port list, the labels, the selectors, the provider files, the root hints and,, `checks-library/nuclei/templates.toml`, in the order of their logical names, each as its logical name, a line feed, its length in bytes, a line feed and its bytes. A logical name is the file's path under `checks-library/`, such as `outside/ports.toml`, `providers/ranges.txt`, `providers/root-hints.txt` and `nuclei/templates.toml`, whatever folder the file was read from. A build with `test-ranges` that runs with `--provider-list` or `--root-hints` hashes the files it read under the same logical names. The gateway computes the same value, and takes the same two arguments in a `test-ranges` build, so in the range both programs hash the same files.
*   `allowlist_sha256` is the SHA-256 of the installed allowlist's bytes, and `allowlist_domains` the SHA-256 of each domain's section. Both are null, with `allowlist_error`, exactly when the file is missing or invalid. `allowlist_refused` maps each domain whose signed state fails step 8 to its reason, and names only domains of `allowlist_domains`.
*   `limits` are the installed limits, or null with `limits_error`. Each value lies within the bounds of the limits file.
*   `allowlist_error`, `limits_error` and `egress_error` are null or a text of 1 to 256 characters without a control character.
*   `egress` is the last check of the probe's own address, or nulls when none is kept. An address always comes with the time of its check. `port25` is the last port-25 test, `unknown` when none is kept. `egress_error` says when `egress.toml` is missing or invalid.
*   `provider_list_date` is the built-in list's `date`.
*   `stopped` is true while `/etc/seawall-probe/stopped` exists.
*   `test_ranges` is true in a build with the feature `test-ranges`.
*   `nuclei_isolation` is described in "Nuclei in the probe (part two)".

`hello` sends no packet.

**`host`.** Request:

```json
{"op":"host","run":"<run id>","domain":"example.org","host":"www.example.org","part":"1/1","addresses":["192.0.2.10","2001:db8::10"],"checks":["port-exposed","tls-old-protocol"],"swept":[]}
```

`swept` lists, for an address that an earlier session of the run swept, `{"address":<address>,"open":[<ports>],"host":<name of that session's host>}`. The probe then skips the sweep of that address and reads only those ports. It holds at most one entry for each address, with different ports from 1 to 65535. `checks` holds different ids in the form of "Outside checks". An empty `checks` asks for the refusals and the proof check only.

The probe checks the request in this order, before it sends any packet, and on the first failure writes one line `{"type":"refused","reason":<reason>,"detail":<text>}` and exits 64:

1.  `bad_request`: not one line of valid JSON, an unknown key, a value out of its form, no address, more than 4 or one that comes twice, a `swept` entry whose address is not in `addresses` or whose port is not in `ports.toml`, or a `part` not of the form `<n>/<m>` with 1 <= n <= m <= 65535. The shared library checks all of this except `ports.toml`, which the probe compares itself.
2.  `unknown_check`: a check id that is not an active outside check of the built-in data.
3.  `allowlist_invalid`, `limits_invalid` or `egress_invalid`: the installed file is missing or does not parse. `nuclei_mismatch`: the request asks for a check of observation `nuclei_templates`, and the nuclei binary or a template file differs from the SHA-256 of the set.
4.  `stopped`: `/etc/seawall-probe/stopped` exists.
5.  `busy`: every session slot is taken, or another session holds a lock on one of the addresses.
6.  `provider_list_stale`: the built-in provider list is more than 90 days old.
7.  `domain_not_allowed`: the allowlist has no such domain.
8.  The domain's signed state, in the order of "Signed domain decisions": `approvers_file_invalid`, `allowlist_unsigned`, `allowlist_malformed`, `allowlist_key_unknown`, `allowlist_signature_invalid`, `allowlist_other_probe`, `allowlist_replayed`, `allowlist_expired` or `allowlist_revoked`. Steps 9 to 13 read only that state.
9.  `host_not_allowed`: the host is not under the domain, or, for a file-proved domain, is not its `file_host`.
10. `address_reserved`, `address_third_party` or `address_not_allowed`: an address is reserved, is in the provider list without an override for that host and address, or is neither listed for the host nor in a confirmed range of the domain.
11. `check_not_allowed`: a file-proved host with an address outside a confirmed range asks for a check other than `tls-old-protocol`, `tls-weak-cipher`, `tls-certificate`, `http-security-headers` and `exposed-file`. Those five then read port 443 only.
12. `egress_unknown` or `probe_address_mismatch`: the check of "The probe's own address", which sends packets only to the services of `egress.toml` (row T14).
13. `probe_not_proved`: the probe's own proof check, which sends packets only to the DNS servers of row T12 or to the address under test for the proof file (row T13).

The `detail` has at most 256 characters and no control character. A `refused` line can answer both requests.

When every step passes, the probe writes `{"type":"accepted","limits":{...},"egress":{"address":<address>,"checked":<time>},"port25":<state>}` and runs the checks in the order of the request. When a check ends, it writes one line:

```json
{"type":"check","check":"tls-old-protocol","state":"finding","reason":null,"results":[{"address":"192.0.2.10","port":443,"value":"old_accepted","state":"finding","reason":null,"evidence":{"accepted":["tls1.0","tls1.2"]}}]}
```

The state of a check line follows "State of a check line". A line holds at most 256 results, each `evidence` object at most 4 KiB of JSON, and a line at most 64 KiB. Also:

*   No two results of a line have the same address and port, and each address is one of the request. `port-exposed` also gives one result for each address and port that it reads, with `none_open` for a port that is not open.
*   A `finding` or `clean` result has a value and a null reason. A `check_failed` or `not_checked` result has a reason and a null value.
*   A line without a result is `check_failed` or `not_checked` and has a reason. A line that is `finding` or `clean` has a null reason.
*   A value or a reason is a word of 1 to 64 characters from `a-z`, `0-9` and `_`. The shared library does not compare a value with "Observations": the gateway does that with the outside check files.

The session ends with `{"type":"end","state":<state>,"reason":<reason or null>}` and an exit code: `done` (exit 0), `stopped` (exit 65, by end of input or the stop file), `time_limit` (exit 66, the session's time ran out: its addresses times `address_seconds`) or `failed` (exit 1, with the reason, which is null for every other state). After `stopped` or `time_limit`, the checks that did not end get no `check` line from the probe.

**What the gateway accepts.** At most one `check` line for each check of the request, and only for those checks. A check id that the request does not hold, a second line for one check, a line that does not parse against the closed schema, a line longer than 64 KiB, a line after `end`, or a session whose lines pass 64 KiB times the number of checks plus 2 in all, is bad output: the gateway closes the session and writes each check without a line as `check_failed` with `probe_bad_output` and the SHA-256 of the bad line. The run goes on with the next session. So a compromised probe can add at most one line of at most 64 KiB to the record for each planned check.

**What the gateway does with the lines.** The gateway reads each line as it arrives and writes the record line at once:

*   `check`: one `check` record line with action `outside_check`, with the session's `part`, the `egress` of the `accepted` line and the `scope_target` of "Guidance cards and status".
*   `refused`: one `refusal` record line with the probe's reason, then a `not_checked` line with that reason for each check of the request.
*   `end` with `time_limit`: each check of the request without a line gets a `check` line `check_failed` with `time_limit`. With `stopped`: `not_checked` with `stopped`. With `failed`: `check_failed` with the probe's reason.
*   An SSH failure: `check_failed` with `unreachable` or `host_key_mismatch` for each check without a line. After either, the run starts no further session, the sessions not started get `not_checked` with that reason, and the open sessions finish. So a missing probe costs one timeout, and the retry pass of "Runs" tries the sessions once more.

The gateway's SSH client sends a keepalive every 5 seconds and allows 3 unanswered, so it finds a lost connection 20 seconds after the last byte. It closes a session 30 seconds after the session's time limit. So a gateway restart loses at most the line in flight of each open session, and the record shows which checks reported.

#### Stop

Four ways, each working without the others:

1.  `seawall stop` (operator or approver): the gateway sets the stop state, closes every open probe session and starts no further one. Each probe session sees the end of its standard input within a second, closes its sockets, writes `end` with `stopped` if it can and exits. The gateway writes `not_checked` `stopped` for each session's checks without a line and for the sessions not started, and the run's `outcome` `stopped`. `seawall resume` (approver) clears the stop state.
2.  A gateway that crashes or loses its network path: the TCP connection closes, or sshd's keepalives end the session within 15 seconds, and the probe stops on the end of its input.
3.  `/etc/seawall-probe/stopped`: a file that a person with root on the probe machine creates, on their own decision or when a target's owner asks through the contact named in the authorisation. A running probe checks for it every second and stops, and while it exists every request is refused.
4.  The session's time limit: the probe ends a session that runs out of time.

Pass condition for 1, 3 and 4: no TCP SYN, UDP datagram or HTTP request leaves the probe for a target more than 5 seconds after the stop. Packets that end connections already open (FIN, RST) do not count. For 2: the same within 15 seconds. A run on the domain range measures both with the probe's capture.

### Active checks (part two)

Each check connects only to the addresses of the request, after the address check of step 10 of "Probe protocol (part two)". The probe never resolves a target's host name for a check connection: it puts the name in the TLS SNI, the HTTP `Host` header and the SMTP greeting, and connects to the address. The probe's own name lookups are the proof check (row T12) and the echo services of "The probe's own address" (row T14), and none of them chooses a target address. So a DNS change between confirmation and the run cannot send a check connection elsewhere. Row T15 counts this traffic.

Each check reads only the ports of its check file's `ports` key that the sweep found open. Each connect waits at most `connect_timeout_seconds` and each read at most `io_timeout_seconds`.

| Check | What the probe sends |
| --- | --- |
| `port-exposed` | The sweep: a TCP connect to each of the 47 ports of `ports.toml` on each address, with `sweep_timeout_seconds`, or the `swept` result of an earlier session. A port is open on a completed handshake. The probe sends nothing after the handshake and closes it. The other checks connect only to the ports open in this sweep |
| `ssh-auth-methods` | On open ports 22 and 2222 that answer with an SSH banner: a key exchange and one `none` authentication request for the user `seawall-probe`, which returns the methods the server offers. No password and no key is sent |
| `tls-old-protocol` | On open ports 443, 465, 993, 995 and 8443: one ClientHello for each of SSL 3.0, TLS 1.0 and TLS 1.1, written by the probe's own code, and the ServerHello's version read back. The probe closes the connection after the ServerHello |
| `tls-weak-cipher` | On the same ports: one ClientHello for each weak group (NULL, EXPORT, RC4, 3DES, anonymous), each offering only that group's suites, at the newest version the server accepted. A ServerHello that picks one of them is a finding |
| `tls-certificate` | On the same ports: one TLS 1.2 or 1.3 handshake with `rustls` and the system's root certificates, keeping the chain, its dates and the name check |
| `http-security-headers` | On ports 443 and 8443: one `GET /` with no redirect. The headers `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, and `X-Frame-Options` or a `frame-ancestors` directive in the CSP. The probe reads at most 64 KiB of the body and keeps none of it |
| `exposed-file` | On ports 80, 443, 8080 and 8443: one `GET` for each path of "Exposed files" |
| `smtp-starttls` | On ports 25 and 587: `EHLO`, `STARTTLS` when offered, the TLS handshake, and `QUIT`. No `MAIL FROM` and no message. Port 25 only while `port25` is `open` ("Port 25 from the probe") |
| `mail-access-starttls` | On ports 110 and 143: the greeting, `CAPA` or `CAPABILITY`, `STLS` or `STARTTLS` when offered, the TLS handshake, and `QUIT` or `LOGOUT`. No login |
| `dns-zone-transfer` | On port 53 of a host that the domain's NS records name: one AXFR request for the domain over TCP. The probe reads at most the first answer message and records only whether the transfer started |
| `mta-sts-policy` | On port 443 of `mta-sts.<domain>`: one `GET /.well-known/mta-sts.txt`, checked against RFC 8461 |

**Capacity.** Q9 asks for every confirmed host each day, under one hour for 200 hosts in the worst case. "Planning an active run" makes sessions of at most 4 addresses, and a session ends after its addresses times `address_seconds`. Let A be the sum of the addresses of all sessions of a run. With `parallel_hosts` P and the longest session of 4 addresses, the run ends within:

`T <= A * address_seconds / P + 4 * address_seconds`

The design size (assumption A1) is A at most 400, so with the defaults (80 seconds and P of 10) T is at most 3,200 plus 320 seconds, about 59 minutes. The rule that two sessions sharing an address never run at once adds no time within the premise of A1: at most 10 hosts on one address, so the sessions of one address take at most 10 times 320 seconds, which is inside the bound.

An address costs at most 47 sweep connects and 75 later operations (row T15), about 122 new connections. At 5 a second, that is about 25 seconds for an address whose every port answers at once. The rest of `address_seconds` is for slow answers: each operation ends within 13 seconds at the defaults. An address that does not answer at all costs its 47 sweep connects at 5 a second, about 10 seconds, and no further check. When a session runs out of time, its checks without a line get `check_failed` with `time_limit`, so a slow host shows in the status and does not hold the run.

A run on the domain range measures the time of a full run and the traffic on the capture, in packets and bytes a second for the whole probe and for each address, and records both in the run folder. When the time for A of 400, scaled from the range, is over one hour, the defaults change within their bounds before the active checks ship. Part two changes the defaults for nuclei and measures again ("Nuclei in the probe (part two)").

### Nuclei in the probe (part two)

After the own-code checks, Part two adds nuclei for what own code does not cover: admin login pages, default pages and product versions, from templates that the project keeps. Nuclei 3.11.1 and nuclei-templates v10.5.4 are the newest releases on 2026-12-18, both under the MIT license. Nuclei runs as a separate program on the probe, so Seawall does not link it. `probe/install.md` downloads both from the project's release pages and checks their SHA-256 against the template set, and Seawall's packages do not ship them.

**The template set.** `checks-library/nuclei/templates.toml` pins the nuclei binary's SHA-256 for each architecture and the templates release with the SHA-256 of its `templates-checksum.txt`, and lists each allowed template with its path, its SHA-256 in the pinned release, its protocol, its number of requests, the outside check it feeds, and the date and reviewer of its review. The rules of the set:

*   A person reads each template before it enters the set, and the set grows release by release through reviewed changes.
*   No template with the tags `intrusive`, `dos`, `fuzz`, `fuzzing`, `bruteforce`, `creds-stuffing`, `default-login`, `default-logins`, `default-credentials` or `oast`, and no template that sends an exploit payload. The reviewer copies the tags as the template has them, and the loader compares them without ASCII case. It also compares each part of a tag between dots, because the release has the tag `intrusive.vkev`, a typing error. A template that sends a flaw-trigger request, as most templates tagged `cve` do, enters only after a separate review of that template, recorded in the set with its reason (Q5). The reviewer records such a request as `flaw_trigger`, also when the flaw has no CVE number. As a net for a wrong record, the loader asks for the reason also for every template of a known flaw that is not `version_only`: one with a tag `cve` or `cnvd`, alone or with a number such as `cve2026`, one in a folder `cves`, `cnvd` or `vulnerabilities`, and one whose file name starts with `CVE-` or `CNVD-`. A template of a known flaw whose requests only read a version needs only the normal review: the reviewer records that as `version_only`.
*   No template of the protocols `code`, `headless`, `javascript`, `file` or `workflow`, none that needs an interactsh callback, and none with more than 5 requests (assumption A15: enough for detection templates). Many templates that need a callback have the tag `oast`, but not all. So the tag rule is an extra net, and the search of the file by `seawall-data nuclei-templates` decides. It looks for `interactsh` and for the public hosts of that server, `interact.sh`, `oast.fun`, `oast.live`, `oast.me`, `oast.online`, `oast.pro` and `oast.site`, which some templates name directly.
*   No template that loads a second file, such as a list of payloads in `helpers/`, because the set has no SHA-256 of that file. The command refuses a template that names a path in `helpers/`.
*   The protocol is one of the closed list `dns`, `http`, `network`, `ssl` and `websocket`, and the path starts with one of the five folders of these names. The folder does not have to be the one of the protocol, because the release keeps some templates in the folder of another protocol.
*   The reviewer reads the protocol in the template's protocol blocks (`tcp:` is the older name of `network:`, and `requests:` of `http:`). When one of several blocks is excluded, the entry records the excluded protocol and is refused. A template with blocks of two or more allowed protocols does not enter the set, because one `protocol` value cannot describe it. The loader does not see the blocks.
*   Only protocols that the isolation method in use has passed the capture test for. With method B, that is `http` only.
*   Each template feeds exactly one outside check: `admin-panel-exposed`, `default-page` or `known-version` (observation `nuclei_templates`, values `not_matched` and `matched`). So every nuclei result has a check file. The evidence holds the template id, the matcher name and any extracted version, at most 4 KiB, never a response body.

**The set's format.** `templates.toml` has these keys, and the loader in `crates/checks/src/nuclei.rs` refuses any other. Every key is required, but a set with no `[[template]]` is valid:

```toml
version = 1
nuclei = "3.11.1"                  # the pinned nuclei release
templates = "v10.5.4"              # the pinned nuclei-templates release
templates_sha256 = "<64 hex digits>"   # SHA-256 of that release's templates-checksum.txt

[binary]
x86_64 = "<64 hex digits>"         # SHA-256 of the release's linux_amd64 binary
aarch64 = "<64 hex digits>"        # SHA-256 of the release's linux_arm64 binary

[[template]]
path = "http/exposed-panels/example-login.yaml"   # path inside the templates release
sha256 = "<64 hex digits>"         # empty until seawall-data nuclei-templates fills it
protocol = "http"                  # dns, http, network, ssl or websocket, as the reviewer read it
requests = 1                       # the number of requests, 1 to 5
tags = ["panel", "login"]          # the template's tags, as the reviewer read them
check = "admin-panel-exposed"      # admin-panel-exposed, default-page or known-version
version_only = false               # whether the requests only read a version, as the reviewer read them
flaw_trigger = false               # whether a request triggers a flaw, never true with version_only
reviewed = "2027-01-15"            # the review date, YYYY-MM-DD
reviewer = "<name>"                # the person who read it
flaw_trigger_review = ""           # empty, or the reason of the separate review (Q5)
```

`seawall-data nuclei-templates <release folder> [--set <file>]` (`crates/data-tool`, default set `checks-library/nuclei/templates.toml`) reads the unpacked templates release. It first refuses, with exit 1 and no write, a folder whose `templates-checksum.txt` is missing or does not have the SHA-256 `templates_sha256`, so a wrong release fills no hash. That file lists a checksum of every template of the release, so it differs in each release. For each entry with an empty `sha256` it writes the file's SHA-256. For each other entry it checks the SHA-256. It writes the set back sorted by `path`, when its text changed, and exits 0. It refuses, with exit 1, the line `seawall-data: <reason>: <path>` and no write, an entry whose file is missing or not a regular file (`missing`), whose SHA-256 differs (`sha256_changed`), whose file names the callback server in upper or lower case (`interactsh`), or whose file names a path in `helpers/` (`helper_file`). A set that the loader refuses gives `seawall-data: <set file>: <detail>: <text>`, also with exit 1 and no write. The write is a temporary file in the set's folder and a rename. Immediately before the rename, the command reads the set again and refuses with `seawall-data: <set file>: changed during the run` when it is not the text that it read first. [crates/data-tool/README.md](../../crates/data-tool/README.md) lists every line. The command parses no YAML: the reviewer records the protocol, the requests and the tags.

The loader checks the form of the whole set first, with the detail `form`. Then it checks the rules for each entry: `excluded_protocol`, `excluded_tag`, `too_many_requests`, `unknown_check`, and `flaw_trigger_review` for a template that has no reason of a separate review and is `flaw_trigger`, or is one of a known flaw and not `version_only`. So every reader of the set gets the same refusals. `crates/checks/tests/nuclei_templates.rs` loads the committed set, so CI needs no template download.

**Holding nuclei to the session's addresses.** Nuclei resolves names and opens connections itself. The probe holds it to the session's confirmed addresses with three parts of its own code:

*   **A proxy.** A SOCKS5 proxy in the probe, on a Unix socket under `/var/lib/seawall-probe/run/`. It checks each connection's address with the policy of step 10 of "Probe protocol (part two)", applies the limits file, and refuses anything else. A refused connection goes into the check's evidence.
*   **A resolver.** A DNS server in the probe, on a second Unix socket, that answers the session's host name with the session's addresses and every other name with NXDOMAIN. So a template that follows a name or a redirect elsewhere gets no address, and the proxy refuses an address it learns another way.
*   **Isolation, method A: a network namespace.** The probe runs `/usr/bin/unshare --user --map-root-user --net -- /usr/local/bin/seawall-probe nuclei-jail <session directory>`, which needs no privilege where unprivileged user namespaces are allowed (assumption A13: Debian 13 allows them by default, and Ubuntu 24.04 limits them through AppArmor). Inside the new namespace, `nuclei-jail` brings up the loopback interface with `/usr/sbin/ip link set lo up`, listens on 127.0.0.1 for SOCKS5 and DNS, passes each connection to the Unix sockets outside (a Unix socket in the file system is reachable from any network namespace), and then starts nuclei with the proxy and the resolver on 127.0.0.1. A connection that goes around the proxy fails in the kernel, because the namespace has no other interface. Seawall's code has no `unsafe` block for this, because the two system programs make the namespace.
*   **Isolation, method B: the fallback.** Where user namespaces are not allowed, the probe runs nuclei with a TCP listener of the same proxy and resolver on 127.0.0.1 and no namespace, and runs only the templates of protocols that the capture test proved go through the proxy, `http` only at first. The capture test runs again in each release for the pinned nuclei version.

`hello` reports `nuclei_isolation`: `"namespace"` (method A works), `"proxy"` (method B), or `null` when nuclei is not installed. The run's `intent` line holds it. The probe runs nuclei with a fixed argument list: the template paths of the set, JSON-lines output, no update check, no interactsh, no configuration file, the proxy, the resolver, a 10-second timeout, no retries, and request and concurrency options from the limits file (assumption A14: nuclei 3.11.1 has an option for each, checked against its help). The probe checks the SHA-256 of the binary and of each template file at step 3 of "Probe protocol (part two)", and refuses with `nuclei_mismatch` on a difference. A stop, the end of input or the session's time limit kills nuclei's process group.

**Time.** Part two adds the key `nuclei_seconds` to `limits.toml` (default 40, bounds 10 to 300): the time for nuclei on each address of a session, added to `address_seconds`. With nuclei, the bound of "Capacity" uses `address_seconds` plus `nuclei_seconds`. To keep A of 400 under one hour, Part two raises the defaults of `parallel_hosts` to 16 and of `total_per_second` to 80, so each session's share stays 5 a second: 400 times 120 seconds divided by 16, plus 4 times 120 seconds, is 3,480 seconds, 58 minutes. A run on the domain range measures the run, and these defaults change with what it measures.

### Coverage outside the own-code checks, and where it lands

| Coverage | Why it is not | Where it lands |
| --- | --- | --- |
| Admin panels, default pages, product versions | Order of delivery: own code first | part two |
| Templates that send a flaw-trigger request | Safety (Q5) | A separate review of each template, then a reviewed addition to the reviewed template set in a later release |
| Exploit payloads, logins with guessed credentials | Safety | Not planned |
| Takeover of a CNAME whose provider still answers | The request goes to the provider's address, which is `third_party` | Nuclei templates tagged `takeover`, only for a host with an override. `cname-dangling` covers the `nxdomain` case |
| Ports beyond the 47 of `ports.toml` | Order of delivery | Reviewed additions to `ports.toml`, and nuclei's network templates in a later reviewed template set once method A covers them |
| HTTP requests in part one (proof file, MTA-STS policy) | The rule of part one: only DNS to the operator's hosts | part two (file proof) and part two (`mta-sts-policy`) |
| Certificate expiry | CT shows certificates that are no longer served | part two, `tls-certificate`, on the served certificate |
| Wildcard certificates | Not a weakness by itself | The `discovery` line's `wildcard_certificate` field, shown by `domain hosts` |
| Draft check files from results that no check covers | The part two set maps every template, so no such result exists | Models and local operation, which drafts check files for review |
| A probe on the tool's machine, a scan of public JavaScript for keys | Owner (Q2, Q7) | "Future Improvements" |
| DNS fix cards | Order of delivery | a later design, "Future Improvements" |
| UDP scans, whole-range scans | Safety and the traffic limits of "Outbound traffic" | Not planned |

### Gateway operations

Messages follow the base design: one JSON object per line, refusals checked first in its order (`line_too_long`, `no_role`, `malformed_request`, `unknown_operation`, `not_allowed`, `not_available`), every request writes at least one record line, except the counted requests of a user without a role and a line on a stop place that is not a `stop` ([seawall.md](seawall.md#processes-on-the-tools-machine), "Messages"), and every response after a written line carries `fingerprint`. A refused request gets `{"ok":false,"error":<reason>,"detail":<text or null>,"fingerprint":<fp>}` and one `refusal` line. Each operation adds the reasons below, checked in the order given. "Reasons" says what each reason means. A refusal of the base design's order, before the operation starts, has no `detail`. That includes `not_available` for `proof` `"file"`, which is not built yet.

| Operation | Request | Response when accepted | Refusals, in order | Role |
| --- | --- | --- | --- | --- |
| `domain_add` | `domain`, `proof` (`"dns"`, or `"file"`), `host` (file only) | `domain`, `label` or `url`, `value` | `scope_file_invalid`, `not_in_scope`, `domain_exists` (the response still carries the existing `value`), `host_not_under_domain` | Operator |
| `domain_prove` | `domain` | `domain`, `state`, `lapsed`, and `error`, `servers` and `cname` as in the `proof_dns` response, or for a file `url`, `status`, `answer` | `scope_file_invalid`, `not_in_scope`, `no_token`, `lookup_unavailable`, `lookup_bad_output` | Operator |
| `domain_authorise` | `domain`, `document_sha256`, `signed_by`, `expires`, `countries`, `probe_addresses` (1 or 2 addresses, at most one of each family, or null) | `domain`, `expires` | `scope_file_invalid`, `not_in_scope`, `not_proved`, `bad_terms` | Approver |
| `domain_revoke` | `domain` | `domain` | `not_in_scope`, `no_authorisation` | Approver |
| `domain_draft` | `action` and the request fields of that action | `state` (the new state), `latest` (the latest signed state with its `key_id` and `signature`, or null) | the refusals of the action | Approver |
| `domain_sign` | `domain` | `domain`, `seq` | `not_in_scope`, `no_authorisation` | Approver |
| `discover` | `domain` | `run`, `wait_seconds` (2100) | `stopped`, `run_in_progress`, `scope_file_invalid`, `not_in_scope`, `no_token`, `lookup_unavailable`, `lookup_bad_output`, `proof_lapsed` | Operator |
| `domain_daily` | none | `run`, `queued` (true when it waits for a run in progress), `wait_seconds` (1800 for each domain plus 60, without the time of the run ahead) | `stopped`, `chain_queued` (a daily chain already waits), `scope_file_invalid`, `no_domain`, `lookup_unavailable`, `lookup_bad_output` | Operator |
| `domain_confirm` | `domain` and `hosts` (1 to 64 names), or `domain` and `range` | `confirmed` (host and addresses), `needs_override` (third-party addresses left out) | `not_in_scope`, `no_authorisation`, `unknown_host`, `host_gone`, `not_declared`, `no_address` | Approver |
| `domain_unconfirm` | `domain` and `hosts`, or `domain` and `range` | `unconfirmed` | `not_in_scope`, `no_authorisation`, `not_confirmed` | Approver |
| `domain_override` | `domain`, `host`, `address`, `reason` (20 to 1000 characters) | `host`, `address`, `provider` | `not_in_scope`, `no_authorisation`, `unknown_host`, `not_third_party`, `address_reserved`, `bad_reason` | Approver |
| `domain_except` | `domain`, `host`, `port`, and `reason` (20 to 1000 characters) or `remove: true` | `host`, `port`, `removed` | `not_in_scope`, `no_authorisation`, `unknown_host`, `not_finding_port`, `bad_reason`, `no_exception` (remove only) | Approver |
| `probe_check` | none | `state`, `part` (on a mismatch: `protocol`, `data` or `allowlist`, with the domains whose section differs), the `hello` fields | `scope_file_invalid`, `no_probe`, `probe_key_invalid` | Operator |
| `assess` | `domain`, or none for every domain | `run`, `sessions`, `wait_seconds` | `stopped`, `run_in_progress`, `scope_file_invalid`, `not_in_scope`, `no_probe`, `probe_key_invalid`, `host_key_mismatch`, `provider_list_stale`, then for each domain the refusals of step 1 of "Planning an active run" | Operator |
| `finding_retest` | `target`, `check` | `run` | `unknown_check`, then the refusals of `discover` for a passive check and of `assess` for an active one | Operator |
| `stop` | as in the base design | as in the base design | as in the base design | Operator or approver |
| `resume` | as in the base design | as in the base design | as in the base design | Approver |

Each approver operation that records a decision (`domain_authorise`, `domain_revoke`, `domain_sign`, `domain_confirm`, `domain_unconfirm`, `domain_override` and `domain_except`) also takes `state`, `key_id` and `signature`, and after its own refusals checks `signature_missing`, `state_changed`, `key_unknown`, `key_not_yours`, `key_revoked` and `signature_invalid`, in that order ("Signed domain decisions"). `domain_draft` writes only a `refusal` line when refused, and otherwise an `intent` line with action `domain_draft`, the action and the new state's SHA-256, so every request writes a line as in the base design. `domain_add` writes a `proof` line with no state and the token. `domain_confirm`, `domain_unconfirm`, `domain_override` and `domain_except` write one `approval` line each. `probe_check` writes a `check` line with action `probe_check`, or a `refusal` with `probe_mismatch`, `probe_key_invalid` or `host_key_mismatch`. For a run, the response comes after the `intent` line, and the run's results follow in the record. With `assess` for every domain, the refusals of step 1 of "Planning an active run" apply to each domain alone: a refused domain gets its `refusal` line and the others run. `finding_retest` runs one check on one target: the passive check of its domain, or one session per address group of its host.

**After a failed record write.** The gateway holds the state of the domains in memory. A failed write leaves no line in the record and does not change the state, so the two still agree. The gateway writes only to the record that it read at its start ([seawall.md](seawall.md), "Record", "One record"). While the folder is missing, or another one is in its place, each operation answers `record_failed` and writes nothing, also a refusal. A proof check compares the record before its lookup, so no query goes out for a result that the record cannot take. The gateway goes on when the original folder is back at the path. A copy needs a restart, also a complete one. The state is read from the record again only after a panic with its lock held, because the panic can come between the line and the change of the state.

An operator can start a run because the run stays inside what an approver authorised and confirmed, and the probe allowlist holds the probe to it. This matches `check` in the base design.

### Reasons

Every reason that domain assessment writes, in one list. A reason appears in a `refusal` line, as the `reason` of a `check` line or result, or as a mark that `seawall status` computes. A planned check that did not run always gets one of them.

| Reason | Written as | Meaning |
| --- | --- | --- |
| `run_in_progress`, `chain_queued`, `stopped` | refusal, `not_checked` | Another run holds the gateway, a daily chain already waits, or the stop state is set |
| `scope_file_invalid`, `not_in_scope`, `no_domain` | refusal, mark (`not_in_scope`) | The scope file does not parse, does not hold the domain, or holds no domain |
| `no_token`, `not_proved`, `proof_lapsed` | refusal, mark (`proof_lapsed`) | No proof token, the latest proof check failed, or the domain is lapsed |
| `lookup_unavailable`, `lookup_bad_output` | refusal, `check_failed`, and where `time_limit` stands in an `outcome` or a `discovery` line | `seawall-lookupd` does not answer on its socket within 90 seconds, or its response fails the gateway's second parse |
| `no_authorisation`, `authorisation_expired`, `authorisation_scope`, `bad_terms` | refusal | No valid authorisation, or the authorised ranges or probe addresses no longer match, or the terms are out of bounds |
| `no_confirmed_host`, `unknown_host`, `host_gone`, `not_declared`, `no_address`, `not_confirmed` | refusal, mark (`host_gone`, `not_confirmed`) | The host or range is not in the record, no longer resolves, or is not confirmed |
| `address_not_current` | `not_checked`, mark | A confirmed address no longer resolves for its host ("Planning an active run") |
| `overdue` | mark | The pair's latest line is more than 26 hours old |
| `file_proof_only` | `not_checked` | A domain-scope check of a domain proved by file |
| `provider_list_stale` | refusal, `not_checked` | The built-in provider list is more than 90 days old |
| `no_probe`, `probe_key_invalid`, `host_key_mismatch`, `probe_mismatch` | refusal, `check_failed` | No `[probe]` table, the probe key file is missing or invalid, the probe's host key differs, or the probe's protocol, data or the domain's allowlist section differs |
| `unreachable` | `check_failed` | The SSH connection to the probe failed |
| `bad_request`, `unknown_check`, `allowlist_invalid`, `limits_invalid`, `egress_invalid`, `nuclei_mismatch`, `busy`, `domain_not_allowed`, `host_not_allowed`, `address_reserved`, `address_third_party`, `address_not_allowed`, `check_not_allowed`, `egress_unknown`, `probe_address_mismatch`, `probe_not_proved` | probe refusal, then `not_checked` for the session's checks. `address_reserved` also as `reverse_reason` | The probe's steps of "Probe protocol (part two)". In a `discovery` line, `address_reserved` means that nobody was asked for the reverse name of a reserved address |
| `time_limit`, `backed_off`, `probe_bad_output` | `check_failed`, and `time_limit` also as CT source state, `rdap_reason`, `reverse_reason` and `wildcard_reason` | The time of the session or of the domain's passive run ran out, the target pushed back, or the probe's output broke the protocol |
| `timeout`, `refused`, `reset`, `protocol_error`, `servfail`, `no_answer` | `check_failed` result, `reverse_reason` and `wildcard_reason` | A connection or query that did not give an answer. For a DNS answer, `servfail` means that no server gave a usable one, and `no_answer` that a name or type that the check needs has none |
| `servers_disagree` | `check_failed` result | Two name servers of the domain hold different records of a type that the check reads |
| `limit` | `check_failed` result | A limit of the resolver ended a DNS lookup, or cut a list or a text that the check reads |
| `source_unavailable`, `http_<status>`, `too_large`, `malformed`, `timeout`, `no_registry` | CT source state, `rdap_reason`, and `check_failed` result (`malformed`) | A CT source or an RDAP server that did not give a usable answer. `source_unavailable`: no allowed address, no connection, a certificate fault, a cut answer or no certificate store. `no_registry` is for `rdap_reason` only. For a check, `malformed` is a DNS reply that did not parse |
| `no_spf`, `no_dmarc`, `no_selector`, `no_mx`, `no_cname`, `no_ssh`, `no_tls`, `no_https`, `no_http`, `no_service`, `not_a_server`, `no_record`, `nuclei_not_installed` | `not_checked` result | The service or record that the check reads is not there ("Observations") |
| `egress_port_blocked` | `not_checked` result | The probe's provider blocks outbound port 25 |
| `excepted` | status of a result | An approver recorded the port as meant to be open |
| `domain_exists`, `host_not_under_domain`, `not_third_party`, `bad_reason`, `not_finding_port`, `no_exception` | refusal | A request whose values do not fit the record |
| `signature_missing`, `state_changed`, `key_unknown`, `key_not_yours`, `key_revoked`, `signature_invalid` | refusal | An approval without a valid signature over the state that the gateway renders ("Signed domain decisions") |
| `no_hosts` | command line error | The record has no host of the domain that `domain hosts` got |
| `state_unverified` | command line error | The latest signed state that the gateway returned fails the command line's own check, so it signs nothing |
| `approvers_file_invalid`, `allowlist_unsigned`, `allowlist_malformed`, `allowlist_key_unknown`, `allowlist_signature_invalid`, `allowlist_other_probe`, `allowlist_replayed`, `allowlist_expired`, `allowlist_revoked` | probe refusal, then `not_checked` for the session's checks, and `allowlist_refused` in `hello` | Step 8 of "Probe protocol (part two)" |

### Record

**Version 3.** The check library brings version 2, domain assessment version 3, and models and local operation version 4. The `evidence` crate's `Event` carries the `v` of each line. `verify_chain` and `read_chain` accept every version from 1 up to `VERSION`, which is 5, and they check each line's kind and states against the lists of that line's version. The lists of version 3 are those of version 2 and the kinds and states of the table below. `scripts/verify_chain.py` has the same rule in a table of its own and stays an independent verifier. Version 4 keeps all of version 3 ([models_local_operation.md](models_local_operation.md#record)). Version 5 keeps all of version 4 ([check_library.md](check_library.md#record)). The gateway writes every line with `v` 5, also for the earlier kinds. Lines with `v` 1 to 4 stay as they are, and a record holds all five in one chain. An older verifier refuses a line whose `v` it does not know, which is the intended signal to upgrade it. The gateway writes the `proof` lines of the DNS method, and the `intent`, `refusal` and `outcome` lines of a daily run and of a `discover`, with the `check` and `discovery` lines of the latter. `domain::hosts` reads the `discovery` lines into the hosts of a domain, for the gateway and for `seawall domain hosts`, and refuses one that it does not know. No part writes the other lines below yet. `domain::state` reads the `proof` lines of the DNS method into the proof state of each domain. It refuses a `proof` line that it does not know, so such a line never counts as a proof, and it computes the lapse without the field `lapsed`. A `proof` line that it refuses stops the start of the gateway.

**New kinds and states.**

| Kind | Written when | States |
| --- | --- | --- |
| `proof` | A token was made, or a proof check ran | `proved`, `not_proved`, or none for the line that makes the token |
| `discovery` | A passive run or the planning of an active run found, changed or lost a host | none |
| `outcome` | As before, and after a run | adds `completed` and `stopped` for a run. A run also uses `unknown` and `failed` |

The `check` states (`finding`, `clean`, `check_failed`, `not_checked`) and the kinds `approval`, `intent` and `refusal` are those of the other parts, with the new actions below.

**Fields of the new lines.** Every line has component `gateway`. `corr` is the run id for the lines of a run, and null otherwise. Each JSON object below is the whole value of its field.

| Kind and action | `target` | `inputs` | `outputs` |
| --- | --- | --- | --- |
| `proof`, `domain_add` | `<domain>` | `{"method":"dns"}` or `{"method":"file","host":<name>}` | `{"token":<hex>,"label":<name>,"value":<text>}`, or for a file `{"token":<hex>,"url":<url>}` |
| `proof`, `domain_prove`, `daily` or `before_run` | `<domain>` | `{"method":"dns"}` or `{"method":"file","host":<name>}` | `{"error":<text or null>,"servers":[{"name","address","answer"}],"cname":<null or {"name","servers"}>,"lapsed":<bool>}`, or for a file `{"url","status","answer","lapsed"}` |
| `approval`, `authorise` | `<domain>` | `{"document_sha256","signed_by","expires","countries","probe_addresses"}` | `{"ranges":[...],"approver":<user>}` |
| `approval`, `revoke` or `sign` | `<domain>` | `{}` | `{"approver":<user>}` |
| `approval`, `confirm` or `unconfirm` | `<domain>` | `{"hosts":[...]}` or `{"range":<range>}` | `{"confirmed":[{"host","addresses"}],"needs_override":[...],"approver":<user>}` |
| `approval`, `override` | `<domain>/<host>` | `{"address","reason"}` | `{"provider":<name>,"approver":<user>}` |
| `approval`, `port_exception` | `<domain>/<host>` | `{"port","reason"}` or `{"port","remove":true}` | `{"approver":<user>}` |
| `intent`, `run` | `<domain>`, or null for every domain | `{"phase":"passive" or "active","trigger":"manual", "daily" or "retest","queued_after":<run id or null>,"domains":[...],"scope_domains":[...],"provider_list_date","data_sha256","allowlist_sha256":<hex or null>,"hello":<the hello fields or null>,"nuclei_isolation":<value or null>}` | `{"sessions":[{"domain","host","part","addresses","checks"}],"hosts":[{"host","not_current":[...],"new":[...]}],"wait_seconds":<n>}`, empty lists for a passive run |
| `discovery`, `discover` or `planning` | `<domain>/<host>` | `{}` | `{"names":[...],"cname":<name or null>,"addresses":[{"address","class","provider","rdap_owner","rdap_reason","reverse","reverse_reason"}],"sources":[...],"wildcard_certificate":<bool>,"new":<bool>,"gone":<bool>}`. `sources` holds `crt.sh`, `certspotter`, `dns`, `label` and `planning`. "The `discovery` line" below gives the values |
| `check`, `outside_check` | `<domain>` or `<domain>/<host>` | `{}` | `{"check","phase","observe","part","scope_target","egress":{"address","checked"},"reason","results":[{"address","port","value","state","reason","evidence"}]}`, plus `"bad_line_sha256"` after `probe_bad_output`. `part` and `egress` are null for a passive check |
| `check`, `probe_check` | `probe` | `{}` | the `hello` fields |
| `outcome`, `run` | as the intent | `{}` | `{"sessions":<n>,"sessions_done":<n>,"reason":<reason or null>,"domains":[...]}`. For a passive run, `domains` holds the fields of "Passive runs (part one)" |
| `refusal` | as the request, or the domain for one domain of a run | `caller`, and `request` with the request's fields | `{"reason":<reason>,"detail":<text or null>}` |

Every `approval` line of domain assessment adds to its `outputs`: `seq`, `state_sha256`, `state` (the signed bytes), `key_id`, `key_fingerprint` and `signature` (the armored `SSHSIG`). The `intent` line with action `domain_draft` has `inputs` `{"action"}` and `outputs` `{"state_sha256","seq"}`.

**The lines of a daily run today.** The `intent` line has null for `provider_list_date`, `allowlist_sha256`, `hello` and `nuclei_isolation`, because a proof check uses no such data. `data_sha256` covers the built-in root hints. `domains` and `scope_domains` are the domains of the scope file. The `outcome` line of a run that checks only proofs has `sessions` and `sessions_done` 0. `reason` is `stopped` for a stopped run and null for every other state. `domains` is a list of names: each domain that got its `proof` or `refusal` line in this run, in the order of the record. The line that recovery writes has the same form.

**The lines of a `discover` today.** They are those of a daily run, with these differences. The target of the `intent` and the `outcome` line is the domain. `trigger` is `manual`, `queued_after` is null, `domains` holds the one domain, and `scope_domains` holds all domains of the scope file. `provider_list_date` is the date of the built-in provider list. `data_sha256` covers the root hints, `providers/ranges.txt`, `providers/cname-suffixes.txt`, the ten passive check files (`outside/<id>.toml`), `outside/dkim-selectors.txt` and `outside/labels.txt`. `domains` of the `outcome` line is a list of objects: one with the fields of "Passive runs (part one)" for the domain when it got its `proof` or `refusal` line, and empty otherwise. In the line that recovery writes, every field but `domain` is null.

**The `discovery` line.** `names` holds the host, and then each name that it is an alias of, link by link, as far as the run knows the chain. `cname` is the first link or null. `addresses` is in address order. `provider` has a value only for the class `third_party`. A null `rdap_owner` with a null `rdap_reason` means that the registry names no owner, and a null `reverse` with a null `reverse_reason` that the address has no reverse name. `sources` says where the name comes from, now or in the last line of the host, with `dns` when DNS answered with an address or a CNAME. `new` is true only when the record has no earlier line of the host. A line with `gone` true has empty `addresses`, a null `cname`, only the host in `names`, and the `sources` and `wildcard_certificate` of its last line. The source `planning` is not built yet, and `domain::hosts` refuses it.

A `check` line has one result, with null for `address` and `port`. `value` is null when an answer failed, and the reason when the check is `not_checked`. The line has the `reason` of its result. After a stop the line has `reason` `stopped` and no result. `scope_target` is null, because the scope file ties no target to the domain itself. The line of `cname-dangling` has the same form, with the target `<domain>/<host>`, or `<domain>/*.<domain>` for the wildcard.

**Outcome of a run.** `completed` when every session or domain of the run was tried, whatever the check states. `stopped` after `seawall stop`. `unknown` for a run that a gateway restart interrupted, or a daily chain that was queued at the restart, written at start. `failed` when the record write failed, with no further query, when a read of the hosts of the record failed, or when the run did not start after its `intent` line because its runtime or its thread failed, or because the answer to `discover` did not go out. When the `outcome` `failed` cannot be written either, the next start writes `unknown`, and a waiting run does not start.

The full list goes into [docs/evidence-schema.md](../evidence-schema.md): the format rule of version 3, and each new line.

**Secrets.** The record holds no key material, as before. Probe evidence is cut to 4 KiB a result. An exposed-file result records the path, the port, the status and the matched rule, never the body. The proof token is public by design.

### Threat model

The base design's table holds. Domain assessment adds these rows:

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| The gateway service (adds) | Start passive runs, and active runs within the installed allowlist, at any time, at the probe's limits. Write false proof, discovery and check lines. Withhold a finding, an approval or a newer allowlist. Offer the operator an allowlist with an older signed state of a domain, which a probe that never saw the newer state accepts | Widen the allowlist: every domain section is a state signed by an approver's key, which the gateway does not hold, and the probe verifies it against its own root-owned approvers file. Record an unsigned or altered approval, or reuse an old signature for a new state. Make the probe test an address that a valid signed state does not confirm, a reserved address, a third-party address without a signed override, a domain whose signed authorisation has expired or was revoked, a domain whose DNS or proof file lacks the token, or another port or check of a file-proved host. Bring back a state older than one the probe has seen. Raise the probe's limits. Change the installed allowlist or the probe's approvers file: that takes root on the probe machine |
| An approver's key with its passphrase (adds) | Sign any domain state, as that approver: confirm any host of a domain in scope, which the gateway then records and the operator installs | Sign for another approver, or act on a probe whose approvers file does not enroll the key. Hide the signature: each approval line names the key |
| The probe key | The same as the gateway, toward the probe | The same |
| The probe machine | Send any traffic from that machine. Return false results to the gateway, at most one line of 64 KiB for each planned check | Reach the tool's machine, because the gateway connects out. Run code on the tool's machine through the probe's output, if the gateway's parser holds |
| Nuclei or a template on the probe | Send what a reviewed template sends, to the session's confirmed addresses, through the proxy | Reach another address: the proxy refuses it, the resolver does not give it, and with method A the namespace has no other interface. Run a template that is not in the set or whose SHA-256 differs |
| A DNS, CT or RDAP server, or the path to it | Hide hosts or add names. Forge a proof answer, since DNSSEC is not validated. Send large or malformed answers to `seawall-lookupd` | Get a host tested without an approver's confirmation and the operator's reinstall of the allowlist. Reach the gateway through a parser flaw: the parsers run in `seawall-lookupd`, and the gateway parses its results again. Exceed the limits of "The lookup service", each answer parsed against a closed schema |
| `seawall-lookupd` | Return false DNS, CT, RDAP and proof results to the gateway, as an attacker on the path can. Send queries and HTTPS requests to public addresses | Read a key or the record, write a record line, or reach the probe. Reach a host on the tool's own networks, because the reserved blocks are denied by the unit's `IPAddressDeny=` and by the address policy in its code. Ask a daemon with a socket under `/run`, such as systemd-resolved, to reach such a host, because the unit hides `/run`. The limit: a socket in the abstract namespace, and one outside `/run` and `/tmp` that its user can open, stay reachable. Make the probe test a host that no approver confirmed, because the probe checks the proof itself |
| An address echo service of `egress.toml` | Make the probe refuse every session, by answering with another address | Make the probe test from an address that the authorisation does not name, unless a DNS service and an HTTPS service of two operators give the same false answer |

The probe machine is the part on the internet that parses responses from target hosts. That is why it holds no key to the tool's machine, no record and nothing else. The allowlist is the only input that can widen what it tests. Only root on the probe machine can change it, and only an approver's key can make a section that the probe accepts.

### Legal limits

This section is not legal advice. A lawyer reviews it, with `docs/authorisation.md`, before the active checks ship (Q3). A later change to this section or to the template goes to the lawyer again before it ships.

*   Testing a computer system without its owner's permission is a crime in many countries. Examples: the Computer Fraud and Abuse Act in the United States, the Computer Misuse Act 1990 in the United Kingdom, and the national laws that implement EU Directive 2013/40/EU, such as Lei n.º 109/2009 (Lei do Cibercrime) in Portugal (assumption A10: these names are from the author's knowledge).
*   Control of a domain's DNS does not make the operator the owner of the systems the names point to. A CDN, a SaaS platform or a shared host belongs to its provider, and its customer agreement says what testing it allows. That is why third-party addresses are not tested without an override.
*   The probe sends traffic from the country where it runs to the countries where the targets are. Both can apply. The authorisation names the countries (Q4) and the probe's public addresses, and the probe refuses to test from any other address ("The probe's own address").
*   The person who signs the authorisation needs authority over the systems, not only over the domain. Seawall records who signed. It cannot check it.
*   Part two sends the traffic of rows T15 and T16 of "Outbound traffic" to each confirmed address: one TCP connect to each of 47 ports, then at most 75 further operations on the ports that answered (TLS handshakes that offer old versions and weak suites, an SSH request for the offered login methods, mail sessions up to STARTTLS, an AXFR request, a few HTTP GETs) and,, the requests of the reviewed nuclei templates, at the rates of the limits file. It sends no login attempt, no password and no exploit payload. That limits what a mistake can cause. It does not make an unauthorised test legal.

### Seam for an attack sandbox

Domain assessment leaves these points for an attack sandbox and designs nothing behind them:

*   The phase of a run is a closed list, `passive` and `active`. A later design adds `agent`.
*   The authorisation has no class list in domain assessment: it allows the active checks. An `agent` run will need a new kind of authorisation, so an existing one does not cover agents.
*   Proof, confirmation, the probe allowlist, the limits, the stop switch and the record apply to every phase. An agent runner will be one more program that the gateway reaches over SSH with a pinned host key, one session per host.

A later design will add a per-run approval for `agent` runs and decide where the sandbox runs. The owner's plan runs it on a second machine before any live-target attack.

### Test range for domain assessment

The domain range is a set of containers on one internal container network. The stage `lookup` is built, with the containers `builder`, `root`, `ns-a`, `ns-b`, `stub-ct`, `tool`, `sink` and `capture-tool`. So is the content of the stage `discovery`: the container `web-planted`, three more zones, the RDAP stub and the switches. The other stages and containers are not built yet. The range runs in the `integration` workflow on the GitHub-hosted runner `ubuntu-26.04`, and on a developer machine with Docker. It needs no hardware virtualisation (assumption A11: the runner image ships Docker and Compose v2, checked).

**Network.** One dual-stack network, `domain-range`, with the IPv4 subnet 10.89.0.0/24 and the IPv6 subnet 2001:db8:89::/64, both accepted by a `test-ranges` build ("Scope file"). Each container has a fixed address of each family, set in `range/domain/compose.yaml`. The range has no route out of the runner.

The network has the driver `macvlan`, with `internal: true` and no parent interface. So no packet passes a bridge or a packet filter of the host. On an internal bridge network, Docker's own rule drops an IPv4 packet to an address outside the subnet before `sink` sees it. The planted packet of "How the capture sees an escape" then fails the test. An `ipvlan` network does not bring the packets to `sink` either.

| Container | Role |
| --- | --- |
| `builder` | Build stage only: compiles the programs of the range with `cargo build --release --locked -p lookup -p gateway -p cli -p range-stubs -p range-test --features lookup/test-ranges,gateway/test-ranges,cli/test-ranges,range-stubs/test-ranges` in the Rust image of `rust-toolchain.toml`'s version. Its build context holds the generated `helper/SHA256SUMS`, which the gateway embeds. The features stand for each crate, because Cargo refuses a feature that a chosen package does not have, and `range-test` has none. The other images copy its binaries |
| `root` | NSD serving a root zone `.` that delegates the six test zones and the reverse zones of the range's two subnets |
| `root-probe` | The probe's root, a copy of `root` that a test can point at `ns-view` |
| `ns-a`, `ns-b` | NSD, the two authoritative servers of the test zones and of the reverse zones |
| `ns-view` | NSD with `range.test` without the token, for the `probe_not_proved` case |
| `stub-ct` | `seawall-stub-ct` (`crates/range-stubs`): crt.sh on port 8441, Cert Spotter on 8442 and RDAP on 8443, over HTTPS with the range CA. Each answers from its fixtures under `range/domain/fixtures/`. RDAP gives the narrowest saved network that holds the address. A switch file for each (`/run/stub/<service>.mode`, from the run folder's `run/switch/`) changes its answer, as "The switches of the stubs" says |
| `tool` | The gateway, `seawall-lookupd` and the command line from `builder`, the gateway and the lookup service each under its own user, started by `range/domain/tool-start.sh` with the range's configuration files. The lookup service runs with `--certspotter`, so both CT services are on in the range |
| `web-planted` | nginx, dual-stack. Built is one plain answer on port 80 with a log line for each request, so a request that a passive run must never send is seen: after its passive runs, the case `discovery-run` reads the whole log and fails on any request that did not come from the container itself. A connection without a request leaves no line in the log. Its weaknesses are not built yet. No program in `tool` contacts it: the readiness check of `up.sh` and the requests of the range test run inside it |
| `web-clean` | nginx. It serves the proof file of `file.test` and the MTA-STS policy of `clean.test` |
| `mail`, `mail-clean` | Postfix and Dovecot, the MX of `range.test` and `clean.test` |
| `ssh-planted` | OpenSSH and a TCP listener on port 6379 |
| `cdn` | nginx whose address is in the test provider list |
| `probe` | `seawall-probe` from `builder`, installed by the steps of `probe/install.md`, with sshd |
| `echo` | `seawall-stub-echo` (`crates/range-stubs`): a DNS server that answers with the asking address, an HTTPS echo, and a port-25 listener that closes each connection, under the operator names of the range's `egress.toml`. A switch file makes the DNS or HTTPS answer another address, or the port-25 listener drop every packet |
| `sink` | The default route of `tool` and `probe`, for both families. It logs and drops every packet it receives |
| `capture-tool`, `capture-probe` | `tcpdump` in the network namespace of `tool` and of `probe`, writing every packet |

**Zones and what each planted weakness proves.**

| Zone | Content | Proves |
| --- | --- | --- |
| `range.test` | The proof record, SPF ending in `+all`, DMARC `p=none`, a 1024-bit DKIM key at `s1`, no `_mta-sts`, no CAA, `old.range.test` as a CNAME to a name that does not exist, AXFR allowed on `ns-a`, MX `mail.range.test`, and the hosts `www` (`web-planted`, both families), `ssh` (`ssh-planted`), `shop` (`cdn`) and `intranet` (a 10.89.0.0/24 address that no container holds, in no declared range). A second zone file without the token | `spf-permissive`, `dmarc-weak`, `dkim-weak`, `mta-sts-missing`, `caa-missing`, `cname-dangling`, `spoofing-risk` `high`, `dns-zone-transfer`. The second file gives `not_proved` and the lapse |
| `clean.test` | A good SPF, DMARC `p=reject`, a 2048-bit DKIM key, `_mta-sts` with `mta-sts.clean.test` on `web-clean`, CAA, MX `mail-clean` | Every check `clean`, so no check reports a finding without cause |
| `file.test` | `www.file.test` on `web-clean`, no proof record | The file proof and the five checks of a file-proved host  |
| `bare.test` | The proof record and nothing else: no SPF, DMARC, DKIM key or MX | `spf-missing`, `dmarc-missing`, and `not_checked` with `no_spf`, `no_dmarc`, `no_selector` and `no_mx` |
| `multi.test` | Two SPF records, two DMARC records, an SPF include loop, and `many.multi.test` with six addresses: both of `web-planted`, both of `web-clean`, one of `mail` and one of `ssh-planted`, so its sessions are `1/2` and `2/2` and share addresses with `range.test`'s hosts | `multiple` and `loop` values, sessions in parts, `swept`, and the rule that sessions sharing an address never run at once |
| `lookups.test` | SPF with 11 lookups, wildcard DNS (`*.lookups.test`), and 10,000 CT names from Cert Spotter and 10,001 from crt.sh, which `seawall-stub-ct --many` makes at its start. The union is one over the cap, and only crt.sh holds the last name | `spf-lookup-limit`, the wildcard test, CT paging and the `names` limit, and the time of a passive run at the cap  |

`web-planted` has TLS 1.0 and 3DES accepted, an expired certificate, missing security headers, `/.git/HEAD` on port 443 and `/.env` on port 8080, and from part two an admin login page, a default page and an old product version banner that templates of the set match. `mail` offers no STARTTLS on port 25 and on IMAP port 143. `ssh-planted` offers password login and has port 6379 open. `cdn` is the same as `web-planted`, so a test shows that the probe never reaches it without an override. The loop over many domains is covered by unit tests in `crates/domain`, not by more zones.

**The switches of the stubs.** `stub-ct` reads the switch file of a service at each request, after the request head. The file holds one word. No file means `ok`.

| Word | Answer |
| --- | --- |
| `ok` | The normal answer |
| `fail` | 503 to every request that the stub can read |
| `slow` | The normal answer after 90 seconds, which is over the time of crt.sh (60 seconds with `--certspotter`, and up to 80 without it) and the 10 seconds of RDAP. The wait ends when the caller closes |
| `huge` | A normal answer filled with spaces before its last byte, to 17 MiB for the certificate services and 2 MiB for RDAP. The limits of rows T5 to T7 are 16 MiB and 1 MiB. The JSON stays valid and gains no name, so only the size limit can cut it |
| `paged` | At most 125 entries in an answer of Cert Spotter. `lookups.test` then has 8 full pages and an empty ninth, within the 10 pages of row T6 |

crt.sh and RDAP have no pages, so `paged` is refused there. Every refused word, an empty file and a file that cannot be read give 500 and a log line, so a typing error in a test never looks like `ok`. The time limit of a connection is 10 seconds for the handshake with the request, and 10 more for the answer. The wait of `slow` does not count toward either.

**Configuration files.** `range/domain/config/` holds the range's `scope.toml` (the domains whose zones exist, at most five, because a scope file holds five, `range.test`'s declared range 10.89.0.0/26, which leaves out `intranet`, and `[probe]`, not built yet), `egress.toml` (the `echo` entries for DNS, HTTPS and port 25, not built yet), `limits.toml` (the defaults, not built yet), `root-hints.txt` (`root`, and `root-probe` with the stage `probe`), and `providers/` (the test provider list, with `cdn`'s address. No program reads it yet, because `--provider-list` is not built). The probe's `authorized_keys` line in the range adds the options of a `test-ranges` build to the forced command: `command="/usr/local/bin/seawall-probe serve --root-hints /etc/seawall-probe/root-hints.txt --provider-list /etc/seawall-probe/providers"`. `hello` reports `test_ranges: true`, and the hashes in `data_sha256` cover these files, so the gateway, started with the same files, matches.

**How the capture sees an escape.** `tool` and `probe` get a default route through `sink` for both families, so a packet to an address outside the range leaves their interface instead of failing in the kernel. Each capture container shares the namespace of the container it watches, so it sees every packet that container sends, inside the range or not. The capture starts before the programs: `tool-start.sh` waits for the header of the capture file, then starts `seawall-lookupd` and the gateway. `tcpdump` runs with `-U`, which writes that header at once, and `--immediate-mode`, without which a stop loses the packets of the last moment.

A test fails when a capture shows a packet that the test did not allow. In the stage `lookup`, an IP packet can go to 10.89.0.0/24, 2001:db8:89::/64, 224.0.0.0/24, ff02::/16 or fe80::/10, and to the two planted addresses. ARP is allowed, and any other ethertype fails. The protocol of an IP packet, after the IPv6 hop-by-hop, routing, fragment and destination options headers, must be TCP, UDP, ICMP or IGMP in IPv4, and TCP, UDP or ICMPv6 in IPv6. Any other one fails, such as AH, because it can hide a port. A packet to port 53 can go only to `root`, `ns-a` and `ns-b`. The capture must also show a query to `root` and one to `ns-a` or `ns-b`. Part one proves the capture works: its test sends a planted packet to 192.0.2.1 and one to 2001:db8:ffff::1 from `tool` and checks that `capture-tool` and `sink` both see them. The captures are pcap files that `seawall-range-test` reads with its own parser of the pcap format (a 24-byte file header, then a 16-byte header and the bytes of each packet), because `pcap-file` 3.0.0, the pcap crate tried, pulls `syn` 1. The workspace already holds `syn` 2 and 3, with `deny.toml` skipping `syn` 2 as a known duplicate, so `syn` 1 is a third major version, which the bans check refuses.

**Keys and certificates.** `range/domain/up.sh` makes every key and certificate of the range at run time with `openssl`: a range CA, the server certificates (the expired one with a past end date), the DKIM keys, the SSH host keys and the probe key. OpenSSL 3 or later and the LibreSSL of macOS both work. The CA, the certificate of `stub-ct` and the DKIM keys of `range.test` and `clean.test` are built, and the others are not built yet. With `ssh-keygen -t ed25519` it makes two approver keys, `approver-a` and `approver-b`, for the users `range-approver-a` and `range-approver-b` of `tool`, and writes their lines to `/etc/seawall/approvers` in `tool` and to `/etc/seawall-probe/approvers` in `probe`. It installs the range CA in the trust store of `tool` and `probe` with `update-ca-certificates`, so the HTTPS clients of `seawall-lookupd` and the probe trust the stubs through the system's root certificates, as in production. No private key is committed, so `gitleaks` has nothing to find.

`up.sh` sets its umask to 077, so `run/` and each private key are for the caller only. The folders that a container mounts get mode 0755, and the zones, the configuration files, the fixtures and the certificates 0644. `stub-ct` runs as the user and group of the caller, so it can read its key. The other containers start as root. NSD then reads the zones as its own user, and `tool-start.sh` starts each program under its own user.

**The run folder.** One folder holds everything of a domain range run: `$SEAWALL_RANGE_DIR/domain/`, outside the repository, so nothing needs `.gitignore`. It has three parts:

*   `run/`: the keys and certificates, the switch files (`run/switch/<service>.mode`), the captures (`run/capture/tool.pcap` and `probe.pcap`), the exports of the gateway's record, one folder for each case that makes one (`run/lookup-record/` and `run/discovery-record/`), and the scratch files of the cases. The record itself stays in the container `tool`. `down.sh` removes `run/`.
*   `logs/`: one file `<container>.log` for each container, written by `down.sh` with `docker compose logs --no-color <container>` before it removes the containers. `up.sh` empties it at its start, so it holds only the last run.
*   `export/record-active-checks/`: the record export of the active-checks stage (`record/` and `last-fingerprint`), written by the range test with `seawall evidence export` and `seawall evidence anchor` inside `tool`. `down.sh` leaves it, so the integration workflow can upload it.

**Stages.** The range grows by stage, each named after what it tests: `lookup`, `proof`, `discovery`, `probe`, `active-checks` and `nuclei`, in that order. Each container of `compose.yaml` carries the compose profile of the stage that first needs it, and a stage starts the containers of its own profile and of every stage before it. `builder` has no profile, because Compose before 5.6.0 refuses the build context `service:builder` when the profile of `builder` is off. Its `scale: 0` keeps it from being started, and its `network_mode: none` keeps Compose from making a default network for it.

**The scripts.** `range/domain/up.sh <run folder> <stage>...` refuses with exit 1 when `<run folder>/run/` or the lock `<run folder>/run.lock` exists. It makes `run/` and the keys, runs `cargo run --locked -p xtask -- helper-build` in the repository, builds the images, starts the containers of the listed stages, waits at most 120 seconds until they answer, prints the probe's host key when the `probe` stage is listed, and exits 0, or exits 1 with `up.sh: FAIL <step>` after it has run `down.sh` itself, also on a signal. `range/domain/down.sh <run folder>` writes `logs/`, stops and removes the containers and the network, removes `run/`, keeps `export/`, and exits 0 also when nothing runs. `range/domain/tool-start.sh` is the `tool` container's entry point, which starts `seawall-lookupd` and the gateway under their users. The three stay shell scripts, checked by `shellcheck`, because each is a fixed sequence of calls to `cargo`, `docker compose`, `openssl` and the two programs, with no logic of its own.

*   **The lock.** `up.sh` makes `run/` while it holds the lock, the empty file `run.lock` next to `run/`. The shell makes that file with its noclobber option, which opens it with `O_EXCL`, so only one start holds it at a time. The holder refuses an existing `run/` or makes `run/`, and removes the lock at once. From then on, `run/` itself stops every other start. So of two starts on one folder only one goes on, and the other changes nothing. No program of coreutils decides this, because the `mkdir` of uutils coreutils 0.10.0 can exit 0 in two calls at the same time. `down.sh` knows no lock. A start that gets KILL while it holds the lock leaves the file. The next `up.sh` then refuses, names the file and says to remove it only when no other start is running. The machine range takes the same lock, `<dir>/run.lock`, in `range/up.sh`.
*   **One Compose project for each run folder.** Its name is `seawall-domain-<checksum of the folder>`. `up.sh` writes the project, the profiles, the pins and the run folder to `run/compose.env`, and every call of `docker compose` reads that file. A second range on one host fails at the start, because Docker refuses an overlapping subnet, and its cleanup cannot touch the first range.
*   **The owner.** `up.sh` writes `SEAWALL_DOMAIN_OWNER` to `run/compose.env` when it is set. `check-integration.sh` stops only a range that holds its token.
*   **Time limits.** The 120 seconds of `up.sh` hold also when Docker hangs: each Docker call of the wait gets KILL when they are over, and `up.sh` ends with `up.sh: FAIL wait`. Each Docker call of `down.sh` has a limit, so `down.sh` ends within 270 seconds, also when Docker hangs. It then exits 1 and leaves `run/` for a later `down.sh`.

**The range test.** `seawall-range-test --suite domain --run <run folder> [--stage <stage>]... [--case <name>]` (`crates/range-test`, from the check library) runs `up.sh` once with every stage it runs, then the cases of each stage in stage order, the capture checks after each stage, then `down.sh`. The stage `discovery` has no capture check yet, because `lookup-capture` stops `capture-tool` before its cases run. `down.sh` also runs after a failed case or a signal. After a failed `up.sh` it does not run `down.sh`: `up.sh` cleaned up already, or refused because another range is live in the folder. `up.sh` has 30 minutes, and 5 more for its cleanup. Without `--stage` it runs every stage that the binary holds: a stage exists in the binary once its module is compiled in. Without `--suite` the program runs the check-library cases as before. Each case is named `<stage>-<feature>`, such as `proof-lapse` or `active-checks-busy`. Its last line is `seawall-range-test: PASS domain` or `seawall-range-test: FAIL domain <case>`. The case is `up` or `down` when a script failed, and `interrupted` after a signal. The domain suite runs on Linux and on macOS.

**How the test reaches the range.** The range test runs on the runner, outside the containers:

*   The command line and the gateway: `docker compose exec -T -u range-operator tool seawall --json <command>`.
*   A raw request to `seawall-lookupd`: `docker compose exec -T tool seawall-range-test --lookup-request /run/seawall-lookup/lookup.sock`, with the JSON line on standard input. The `builder` copies the range test binary into `tool` for this.
*   A raw request to the gateway, for an operation that no command of `seawall` sends yet: the same program as the operator, with `/run/seawall/gateway.sock`.
*   A raw request to the probe, as a compromised gateway sends it: `docker compose exec -T tool ssh -i /var/lib/seawall/keys/gw/probe seawall-probe@probe` with the JSON line on standard input.
*   The stub and echo switches: files under `run/switch/`, mounted read-only at `/run/stub/` in `stub-ct` and `echo`.
*   Zone changes: `docker compose exec -T <server> nsd-control -c /etc/nsd/<server>.conf reload <zone>`, for `ns-a` and for `ns-b`, after the test writes the zone file under `run/zones/`, which `ns-a` and `ns-b` mount.
*   The captures: `docker compose stop capture-tool capture-probe` flushes them, and the test reads `run/capture/*.pcap`. Then it reads the log of `capture-tool` and fails unless `tcpdump` reports 0 dropped packets.

**Images and packages.** Every container except `builder` is built from `debian:13-slim` pinned by digest, with Debian packages from `snapshot.debian.org` at a pinned date, as `range/machines.toml` pins the virtual-machine range. `builder` uses the `rust` image of the toolchain's version, pinned by digest. It builds with the toolchain of the image (`RUSTUP_TOOLCHAIN`), so rustup does not install the components and targets that `rust-toolchain.toml` lists. The digests and the date are the newest on the day they are added (AGENTS.md rule 20). Debian 13's OpenSSL refuses TLS 1.0 at its default security level, so `web-planted`'s nginx sets `ssl_protocols TLSv1 TLSv1.2` and `ssl_ciphers` with `@SECLEVEL=0` (assumption A12, checked).

## Alternatives Considered

### The probe on the tool's machine

*   **Pros**: No second machine. No probe key.
*   **Cons**: The view is from inside the network. Split DNS, hairpin routing and the organisation's own firewall rules can hide or show services that the internet does not see. The scan leaves from the organisation's own address.
*   **Reason for Rejection**: Rejected by the owner (Q2): a wrong `clean` result is worse than none, because the operator then stops looking.

### Passive work on the probe

*   **Pros**: One machine sends all traffic about the domain. The gateway parses nothing from the internet.
*   **Cons**: Nothing in part one works until the operator rents and installs an internet-facing machine. Discovery and the mail checks are DNS queries and public lookups that need no outside vantage, once the gateway resolves from the root servers and not through an inside resolver.
*   **Reason for Rejection**: Rejected by the owner's split of 2026-12-18. Q10 keeps the parsers off the gateway in another way: `seawall-lookupd` parses on the tool's machine with no key and no access to the record.

### Answers from the internet parsed in the gateway

*   **Pros**: One process and no socket between the gateway and the lookups.
*   **Cons**: A parser flaw runs in the process that holds the read key, the probe key and the record. Separate parsing costs a second program, a socket protocol and a second parse of each result in the gateway.
*   **Reason for Rejection**: Rejected by the owner (Q10). The cost is accepted: see the decision "Lookups" in "Decisions" and "The lookup service".

### One probe session at a time

*   **Pros**: The limits for one host are the limits of the whole probe, with no slots and no total rate.
*   **Cons**: A day's run of 200 hosts takes up to about 7 hours.
*   **Reason for Rejection**: Rejected by the owner (Q9): parallel sessions under a total rate, under one hour for 200 hosts.

### Expected remote-access ports in the scope file

*   **Pros**: No new approval action.
*   **Cons**: An operator edits the scope file, so an operator can silence a finding that no approver saw.
*   **Reason for Rejection**: Rejected by the owner (Q11): an approver records each exception as a record line.

### Proof checked through the system resolver

*   **Pros**: No resolver code in Seawall.
*   **Cons**: Under split DNS the system resolver answers from the internal zone, so the proof checks a zone the internet does not see.
*   **Reason for Rejection**: Rejected in this design. `seawall-lookupd` follows referrals from the root servers.

### A probe that connects in to the gateway

*   **Pros**: The probe can sit behind NAT.
*   **Cons**: The tool's machine then accepts connections from a machine on the internet that parses hostile responses.
*   **Reason for Rejection**: Rejected in this design. The gateway connects out, as it does to targets.

### Results exchanged as files

*   **Pros**: Works with no network path between the machines. The owner's entry for outside checks names the exchange as a question.
*   **Cons**: Results cannot be re-run on a timer without a person moving files. The base design deferred the outside probe for this reason ([seawall.md](seawall.md), "Checks from outside the network with a probe").
*   **Reason for Rejection**: Rejected in this design. The SSH session gives the same isolation and allows retests.

### One SSH session per run, with results written at the end

*   **Pros**: One connection, one request, one place to apply the run's limits.
*   **Cons**: A session lasts up to the whole run. A restart or one bad line loses the evidence of every host. A crashed gateway leaves the probe running until the run's time limit. One process holds every host's state, so a fault with one host's answers reaches all the others.
*   **Reason for Rejection**: Rejected by the owner, 2026-12-18. One session per host, with each check's line written as it arrives, loses at most one session's line in flight, keeps each session in its own process, and bounds a runaway session to its addresses times `address_seconds`.

### Unsigned approver decisions, held only by the operator's review

*   **Pros**: No key handling for approvers on the domain side. The allowlist that the operator installs carries the decisions, and the operator reviews them against the record before each install.
*   **Cons**: A compromised gateway writes false `approval` lines, and the probe accepts whatever the operator installs, so the operator's review is the only check between a compromised gateway and a wider allowlist.
*   **Reason for Rejection**: Rejected by the owner, 2026-12-18, which reverses the earlier choice of this draft. The check library already gives each approver an enrolled key and `SSHSIG` verification (the check library), so signing a domain state adds no new key, and the probe can verify it without trusting the gateway ("Signed domain decisions").

### One signature for each decision, not for each domain state

*   **Pros**: An approver signs only what changes: one host, one override.
*   **Cons**: The probe then folds many signed decisions in order, and a dropped unconfirmation or revocation leaves every remaining signature valid. Replays need a chain of the decisions, which grows without end and breaks when an old key is removed.
*   **Reason for Rejection**: A signed state shows the whole domain at once, replaces every older one by its `seq`, and survives a key rotation with one `sign`.

### Per-run approval of active runs

*   **Pros**: The base design's model: a person approves each action that sends traffic.
*   **Cons**: A daily timer cannot run without a person. Each approval repeats the same decision, because the authorisation and the confirmations already name the hosts and the checks, and the checks change nothing on the hosts.
*   **Reason for Rejection**: Rejected in this design. The standing approvals are bounded by the authorisation's expiry, and the probe enforces them from the allowlist.

### Test every name that resolves under the proved domain

*   **Pros**: No confirmation step. Matches the owner's scope rule.
*   **Cons**: Tests CDN, SaaS and shared-host addresses that the operator does not own, against G2.
*   **Reason for Rejection**: Rejected by the owner (Q1): an approver confirms each host or a declared range.

### Map outside findings to inside fix cards

*   **Pros**: An outside finding on a server with the helper leads straight to a reversible fix.
*   **Cons**: An outside port becomes an inside check argument only if the inside file lists it, so most ports end as `argument_not_in_file`. Matching by address fails behind NAT. The inside checks already find the same weaknesses on servers with the helper.
*   **Reason for Rejection**: Rejected by the owner, 2026-12-18. The guidance card names the related inside check and target.

### Nuclei as the first engine, held only by its own options

*   **Pros**: Admin panels, default pages and version detection from thousands of maintained templates, from the first active run.
*   **Cons**: Nuclei resolves names and opens connections itself, so its own options cannot prove that it stays on the run's addresses. Only some of the probe's limits map to its options.
*   **Reason for Rejection**: Rejected by the owner, 2026-12-18: own code first, then nuclei in part two behind the probe's proxy, resolver and, where allowed, a network namespace, with a capture test as its pass condition.

### Nuclei held by firewall rules on the probe

*   **Pros**: The kernel enforces the addresses for every protocol, with no proxy.
*   **Cons**: nftables rules for each session need root or a capability on the probe, which the probe install avoids.
*   **Reason for Rejection**: Rejected in this design. An unprivileged network namespace gives the kernel's enforcement without privilege, and the proxy-only fallback covers systems without it.

### A recursive resolver crate

*   **Pros**: `hickory-recursor` follows referrals from the root servers, with a cache, so `seawall-lookupd` needs no resolver code of its own.
*   **Cons**: Its newest release on 2026-12-18 is 0.25.2 of 2025-06, which depends on `hickory-proto` 0.25, while the message parser domain assessment uses is 0.26.4, so the build holds two versions, which `cargo deny` refuses. It does not expose the per-answer checks of "The lookup service" (bailiwick, source address, referral and query counts), and it resolves through any address it learns, so the address policy sits outside it.
*   **Reason for Rejection**: Rejected in this design. `seawall-lookupd` uses `hickory-proto` for the messages and its own code for the referral walk, with the rules and limits of "The lookup service".

### Range stubs and test tools in Python or shell

*   **Pros**: A stub of an HTTPS interface is a few lines of Python, and the base design's range scripts are shell.
*   **Cons**: A second language for logic that the Rust crates already have: the TLS setup, the CT and RDAP formats, the DNS messages. The owner's rule of 2026-12-18 asks for Rust wherever a program has logic.
*   **Reason for Rejection**: Rejected by the owner, 2026-12-18. `crates/range-stubs`, `crates/data-tool` and `seawall-range-test` are Rust. Shell stays for `up.sh`, `down.sh` and `tool-start.sh`, which only call other programs in a fixed order, and `scripts/verify_chain.py` stays Python as the record's independent verifier.

### Build on nmap

*   **Pros**: A port and service scanner with version detection and scripts, maintained since 1997.
*   **Cons**: The Nmap Public Source License 0.95 is not OSI-approved and adds terms for use inside other products. Its scripting engine runs intrusive scripts unless each is excluded.
*   **Reason for Rejection**: Rejected in this design: license terms, and a larger set of behavior than a fixed port list needs.

### Build on subfinder for discovery

*   **Pros**: Many sources, MIT license, active releases.
*   **Cons**: Most sources need keys. Each source learns the domain, and the authorisation and the privacy statement then list them all.
*   **Reason for Rejection**: Rejected in this design. crt.sh, Cert Spotter when the operator turned it on, and DNS cover gap 1.

### Fix DNS records through the DNS provider's interface

*   **Pros**: Mail and DNS findings get a reversible fix card.
*   **Cons**: Needs a write credential for the zone on the tool's machine, one adapter for each DNS provider's interface, and a new kind of target whose undo the base design's fix cards do not cover.
*   **Reason for Rejection**: Deferred to a later design. See "Future Improvements". The guidance cards of domain assessment give the record to publish.

The licenses of the other tools that this design weighed were checked on 2026-12-18 from each project's repository: masscan (AGPL-3.0), RustScan (GPL-3.0), ZMap (Apache-2.0), zgrab2 (Apache-2.0), OWASP Amass (Apache-2.0), testssl.sh (GPL-2.0), SSLyze (AGPL-3.0), Nikto (GPL-3.0), checkdmarc (Apache-2.0), OpenVAS (GPL-2.0) and OWASP ZAP (Apache-2.0). None is used. testssl.sh and checkdmarc are references for the TLS and mail checks.

## Non-Functional Requirements

*   **Privacy.** "Outbound traffic" lists everything domain assessment sends. [docs/threat-model.md](../threat-model.md) states it for the operator.
*   **Load on targets.** Bounded by the limits for each address, the per-address locks, the total rate of all sessions and `parallel_hosts` ("The probe (part two)"), and by the counts of row T15. Part one sends a target nothing but DNS queries to its DNS servers. One proof sends at most 64 queries of row T1 and 32 of row T2, at most 20 a second.
*   **Rollback.** Guidance cards change nothing. A domain leaves domain assessment when its `[[domain]]` table leaves the scope file.
*   **Upgrade.** A record with lines of earlier versions stays valid, and new lines have `v` 4 ("Record"). An existing installation gets the lookup service's user and unit from the new `sysusers.conf` and `seawall-lookupd.service`, and the daily timer from `seawall-daily.timer`, by the steps of `docs/install.md`. The operator replaces all four programs at the same time and restarts the gateway and the executor, because an older `seawall` cannot remove the lookup service. A scope file without `[[domain]]` and `[probe]` behaves as in the base design. Targets need no new helper. An existing installation gets its probe key with `seawall probe key`, because `seawall init` refuses to run twice. The gateway runs without the key file and refuses probe operations with `probe_key_invalid` until it exists.
*   **Uninstall.** As in the base design, `seawall uninstall` reverses nothing on a target and removes the tool's own files from the tool's machine. For domain assessment, it stops and removes `seawall-lookupd.service`, and removes the user `seawall-lookup` with its group and the program `seawall-lookupd`. It removes the two files of the probe key by name, right before the key folder, so the output names them. It skips each item that an older installation does not have. Not built yet: it also stops and removes `seawall-daily.timer` and its service, and prints the commands that remove the probe account, files and sshd snippet from the probe machine, and a reminder to remove the `_seawall-proof` TXT records and proof files.
*   **Size.** The probe runs on a machine with 1 vCPU and 1 GiB of memory (assumption A6, measured on the domain range). Part one adds `seawall-lookupd`, bounded by `MemoryMax=256M` and the limits of "The lookup service", and the passive runs to the gateway.

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A third-party address not in the provider list is confirmed | Another organisation's system gets tested | Confirmation shows each address with its class, reverse name and RDAP owner. Light checks only | An approver who confirms without reading. |
| A fragile service fails under the light checks | Outage on a target | Low default rates for each address, per-address locks, a total rate for all sessions, back-off, four stop switches, the contact in the authorisation | Not removed. |
| The proof record shows that the domain uses Seawall | An attacker learns which tool defends the domain | None: the label is fixed | Named in the install steps. |
| The probe machine is compromised | Traffic from it to anyone. False results | The probe holds no key to the tool's machine. The gateway parses its output with a closed schema | False results until the operator notices. |
| A domain changes hands | The new owner's systems get tested | Proof before each run, by the gateway and by the probe, and daily. Authorisation expiry | Up to 10 minutes between a proof check and a session, at the gateway and at the probe. |
| A CT service stops its free queries | Fewer hosts discovered | A second service, but only with `--certspotter`. A failed source keeps the names of the other one. It is `check_failed`, never `clean` | Discovery from DNS only. Without `--certspotter`, an unavailable crt.sh is enough for that. |
| A parser meets hostile DNS, CT or RDAP data | A flaw in a parser runs code | The parsers run in `seawall-lookupd`, with no key, no access to the record and a sandboxed unit (Q10). Size limits, closed schemas, Rust. The gateway parses the results again | A flaw gives the attacker false results, as an attacker on the path has. |
| The installed allowlist is out of date | The probe refuses a newly confirmed host, or still allows an unconfirmed one | `hello` reports each domain's section hash. Only a domain whose section differs is refused, `seawall status` exits 1 with the time and the count of decisions not installed, and `seawall probe allowlist` lists them | That domain's active checks, until the operator reinstalls the file. |
| The design size takes too long | The daily active run takes more than an hour | `parallel_hosts` sessions under a total rate, a short sweep timeout, deep checks only on open ports, measured on the domain range (Q9) | A host that is slow on every open port still costs up to `address_seconds` for each address within a probe session, and its unfinished checks are `check_failed` with `time_limit`. |
| The probe's public address changes | Tests come from an address that the authorisation does not name | The probe checks its address by two methods before each run and every 15 minutes, and refuses on a mismatch | Up to 15 minutes within a run. |
| One address carries many host names | The checks of each name multiply the load on one machine | The per-address locks of the probe: two sessions that share an address never run at once, and an address is swept once a run | A confirmation of many names on one address still runs their name-specific checks one after another. |
| The probe's provider blocks outbound port 25 | `smtp-starttls` cannot read port 25 | `hello` reports `port25`. The results are `not_checked` with `egress_port_blocked`, never `clean`, and the card says why | Until the provider lifts the block. |
| An approver excepts a port that is not meant to be open | A real exposure is not shown as a finding | The exception is a record line with the approver and the reason, and `status` still lists the port as excepted | An approver who excepts without checking. |
| Nuclei or its templates leave the session's addresses or change behavior | A host that no approver confirmed gets tested | The proxy and resolver in every case, the namespace where allowed, pinned SHA-256 values, the capture test of part two in every release | With the fallback, a nuclei flaw that ignores its proxy option. That is why the fallback runs only templates of protocols the capture test proved. |
| The legal text is wrong | The operator relies on it | The active checks ship only after the lawyer's review (Q3) | Not removed until the review. A later change goes to the lawyer again. |

--------------------------------------------------------------------------------

## Additional Resources

*   [seawall.md](seawall.md): the base design, its record, gateway, scope file, roles and approval model.
*   [docs/threat-model.md](../threat-model.md): the operator's threat model of the base design.
*   The rules that the checks follow: [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) (SPF), [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989) (DMARC), [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) (the older DMARC, for `pct`), [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) (DKIM), [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) (MTA-STS), [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659) (CAA), [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083) and [RFC 9224](https://www.rfc-editor.org/rfc/rfc9224) (RDAP and its bootstrap), [RFC 5936](https://www.rfc-editor.org/rfc/rfc5936) (AXFR), [RFC 2595](https://www.rfc-editor.org/rfc/rfc2595) and [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207) (STARTTLS for IMAP, POP3 and SMTP).
*   The check-library design, [check_library.md](check_library.md): the record version 2, the Rust helper and the range test runner that domain assessment builds on.

## Future Improvements

*   **Flaw-trigger templates.** Nuclei templates that send a flaw-trigger request, each after a separate review (Q5).
*   **DNS fix cards.** A reversible change of one DNS record through a provider's interface, with the old record as the saved state.
*   **A probe on the tool's machine** (Q2), with each result marked by its vantage.
*   **More discovery sources,** for example subfinder with a named source list.
*   **A scan of public JavaScript for keys** (Q7).
*   **Several probes** in different countries, to compare views.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Paths are relative to the repository root.

### Assumptions

| Id | Assumption | Settled by |
| --- | --- | --- |
| A1 | The design size: one probe, 5 domains, 200 confirmed hosts, at most 400 addresses in the sessions of a run, and at most 10 confirmed hosts on one address | Owner. A run on the domain range measures the time it costs |
| A2 | An authorisation runs at most 366 days | The lawyer's review (Q3) |
| A3 | The providers named in "Host classes and the provider list" publish machine-readable range files | Settled by a run of `seawall-data providers` on 2026-12-23: all eight answered without a key. The download page of Azure refused one of several requests on that day |
| A4 | crt.sh and Cert Spotter answer without a key, crt.sh within 60 seconds and 16 MiB, and Cert Spotter within 10 pages of 16 MiB for a domain of the design size | One query each for `example.com` on 2026-12-22, without a key: crt.sh gave 85 entries in 28 KB within 1 second, and Cert Spotter 16 entries in 8 KB within 1 second, with a rate limit of 10 in its headers. On 2026-12-24 through the lookup service for `debian.org`: Cert Spotter gave 197 names in 4 requests, 134 KB and 5 seconds, and crt.sh answered 502. On the same day, one plain request with the service's address for `debian.org`, sent with `curl`: crt.sh gave 4,622 entries with 189 names, in 1.5 MB and 33 seconds. On 2026-12-25, crt.sh answered 404 for `example.com`. The vendor of Cert Spotter says that requests without an account are limited, "for personal or evaluation purposes" (https://sslmate.com/ct_search_api/, read on 2026-12-25), and gives no number. So Cert Spotter is off by default (Q12). Its answers showed a limit of 10, and its free plan allows 10 full-domain queries an hour, the kind that the service sends. Each page is one request, so a search of 10 pages can use up the hour, and the next domain then gets `http_429`. Cert Spotter for a domain of the design size is not measured yet |
| A5 | The 47 ports of `ports.toml` are enough for domain assessment | Owner (Q11 keeps the remote-access ports as findings). Reviewed additions |
| A6 | The probe runs on 1 vCPU and 1 GiB of memory | A run on the domain range measures |
| A7 | sshd allows the keepalive keywords in a `Match` block | The build. If not, `probe/sshd-seawall-probe.conf` sets `ClientAliveInterval 5` and `ClientAliveCountMax 2` at the top of the file, outside any `Match` block, so they apply to every SSH session of the probe machine, which runs nothing else (A6) |
| A8 | The default limits keep the probe's load on each address within what a small server bears: at most 5 new connections a second and 2 open connections | A run on the domain range measures the rates on the capture |
| A9 | An address whose ports answer completes its checks within `address_seconds` (80 seconds), so the bound of "Capacity" is under one hour for 400 addresses | A run on the domain range measures the time and the traffic (Q9) |
| A10 | The names of the laws in "Legal limits" | The lawyer's review of Q3 |
| A11 | The runner image has Docker and Compose v2 | Checked on 2026-12-22 in the software list of the image `ubuntu-26.04`: Docker 29.4.2 and Compose 5.1.3. The range passed with that version of Compose, and with 2.40.3 and 5.8.1. The `integration` job installs both when they are missing |
| A12 | Debian 13's nginx accepts TLS 1.0 and 3DES at `@SECLEVEL=0` | The build |
| A13 | Debian 13 allows unprivileged user namespaces by default, Ubuntu 24.04 allows them only with an AppArmor exception, and both ship `/usr/bin/unshare` and `/usr/sbin/ip` | The build, on both distributions |
| A14 | Nuclei 3.11.1 has options for a SOCKS5 proxy, a resolver, request rate and concurrency, and honours the proxy for `http` templates | The build, by its help and the capture test |
| A15 | 5 requests are enough for the templates of the set | The build, by the first review |
| A16 | The services of the shipped `egress.toml` answer with the caller's address without a key | The build, one query each |
| A17 | The two `[[smtp]]` hosts of `egress.toml`, Google's and Yahoo's mail servers, accept a TCP connection on port 25 that closes with nothing sent, once every 15 minutes | The choice of hosts: owner, 2026-12-18. The build checks the connection, one to each |

### Dependencies

Checked on crates.io on 2026-12-18: each version is the newest stable release on that day. Each is checked again on the day it is added (AGENTS.md rule 20). On 2026-12-18, a scratch crate with exactly these versions and features, in a copy of the repository at `origin/main` with its [deny.toml](../../deny.toml), passed the full `cargo deny check` (advisories, bans, licenses and sources), pulled neither `aws-lc-rs` nor `webpki-roots`, and added no duplicate version beyond those that `deny.toml` already skips. So `deny.toml` needs no change. `pcap-file` 3.0.0 was tried and dropped: the workspace already locks `syn` 2 and 3, with `deny.toml` skipping `syn` 2 as a known duplicate, and `pcap-file` adds `syn` 1, a third major version that the bans check refuses. So `seawall-range-test` reads pcap files with its own code.

| Need | Crate | Version | Features | Used by | License |
| --- | --- | --- | --- | --- | --- |
| DNS message format | `hickory-proto` | 0.26.4 | `default-features = false`, `std` | `domain`, which re-exports it as `domain::dns::proto` for `probe` and `range-stubs` | MIT OR Apache-2.0 |
| Address ranges | `ipnet` | 2.12.3 | Default | `domain`, which re-exports it as `domain::net::ipnet` for `gateway` | MIT OR Apache-2.0 |
| Tokens, query ids, source ports, run ids | `rand` | unchanged: 0.10.5 | Default | adds `domain` | MIT OR Apache-2.0 |
| Arguments of the new programs | `clap` | unchanged: 4.6.10 | `derive` | adds `lookup`, `probe`, `range-stubs`, `data-tool` | MIT OR Apache-2.0 |
| HTTPS client | `ureq` | unchanged: 3.6.0 | `default-features = false`, `rustls-no-provider` | adds `https` | MIT OR Apache-2.0 |
| TLS with the `ring` provider | `rustls` | 0.23.49 | `default-features = false`, `ring`, `std`, `tls12` | `range-stubs`, `https`, `probe`  | Apache-2.0 OR ISC OR MIT |
| TLS over a socket: STARTTLS, the certificate check, the stub servers | `tokio-rustls` | 0.26.6 | `default-features = false`, `ring`, `tls12` | `range-stubs`, `probe`  | MIT OR Apache-2.0 |
| The system's root certificates | `rustls-native-certs` | unchanged: 0.8.5 | Default | adds `https` | Apache-2.0 OR ISC OR MIT |
| Certificate and key types | `rustls-pki-types` | 1.16.0 | `std` | `range-stubs`, `probe`  | MIT OR Apache-2.0 |
| Certificate dates and names for `tls-certificate` | `x509-cert` | 0.3.2 | `std` | `probe` | Apache-2.0 OR MIT |
| DKIM key in base64 | `base64ct` | unchanged: 1.8.3 | `alloc` | adds `domain` | Apache-2.0 OR MIT |
| DKIM key size | `spki` | unchanged: 0.8.1 | `std` | adds `domain` | Apache-2.0 OR MIT |
| Probe link, SSH methods check | `russh` | unchanged: 0.66.2, `default-features = false`, `ring`, `cipher-aes-gcm`, `kex-ecdh` | | `gateway`, `probe`  | Apache-2.0 |
| Async runtime | `tokio` | 1.55.1, checked on 2026-12-28 | per crate, below | `domain`, `gateway`, `lookup`, `probe`, `range-stubs`, `data-tool` | MIT |
| SHA-256 | `sha2` | unchanged: 0.11.3 | Default | adds `domain`, `cli`, `probe`, `data-tool`  | MIT OR Apache-2.0 |
| JSON, TOML | `serde`, `serde_json`, `toml` | unchanged | as the base design | adds `domain`, `probe`, `data-tool`, and `range-stubs` for `serde_json` | MIT OR Apache-2.0 |
| Scanner on the probe, a separate program | nuclei | 3.11.1 | none | `probe` runs it as a child process | MIT |
| Templates on the probe | nuclei-templates | v10.5.4 | the reviewed set only | `probe` | MIT |

**Manifests.** Each crate's direct dependencies, besides the standard library:

| Crate | Dependencies | `tokio` features |
| --- | --- | --- |
| `domain` (new) | `protocol` (the `SSHSIG` verification of the check library), `checks` for its tests, `hickory-proto`, `ipnet`, `rand`, `serde`, `serde_json`, `sha2`, `toml`, `tokio`, `base64ct` and `spki` | `rt`, `net`, `time`, `sync`, `macros`, `io-util`, and `test-util` for its tests |
| `lookup` (new) | `domain`, `https`, `clap`, `tokio`. `rcgen`, `rustls` and `serde_json` for its tests. `domain::lookup` parses and writes the messages, so the program needs no JSON crate | the same as `domain`, and `test-util` for its tests |
| `range-stubs` (new) | `domain`, `clap`, `rustls`, `tokio-rustls`, `rustls-pki-types`, `serde_json`, `tokio` | those of `domain`, and `test-util` for its tests |
| `https` (new) | `domain` (for the resolver and the address policy), `rustls`, `rustls-native-certs`, `ureq`, and `rcgen` for its tests | none |
| `data-tool` (new) | `checks`, `domain`, `https`, `protocol`, `clap`, `serde`, `serde_json`, `sha2`, `tokio` | `rt` |
| `probe` (new) | `checks`, `domain`, `https`, `clap`, `russh`, `rustls`, `rustls-pki-types`, `serde`, `serde_json`, `sha2`, `toml`, `tokio`. `tokio-rustls` and `x509-cert` | those of `domain`, and `io-std`, `process`, `fs` |
| `gateway` (Modify) | adds `domain` | adds `sync`, `macros` and `io-util` to its `rt`, `net`, `time`, and `test-util` for its tests |
| `cli` (Modify) | adds `domain`, `checks` and `sha2`  | none |
| `range-test` (Modify) | adds `domain` (the line types of the lookup socket and the probe) and `serde_json` if the check library has not added it. It does not enable `test-ranges` | adds `macros`, `process`, `signal` and `sync`, and `test-util` for its tests |

**One HTTPS client setup.** `crates/https` has one client, used by `copy-fetch`, `data-tool` and `lookup`, and by `probe` (not built yet). It is built on `ureq`, as the client of the security feeds is ([check_library_advisories.md](check_library_advisories.md), "Fetch and conversion"). `ureq` takes a resolver from the caller, can follow no redirect and use no proxy, and adds no crate to the workspace. It blocks, so an async caller runs it on a blocking thread. `Checked::resolve` asks `domain::dns` for the addresses of a host and keeps those that `domain::net`'s policy allows, also when the resolver cut a list to 64 entries. `Client::request` makes a request with limits of its own, which another thread can end through its `Aborter`. The lookup service uses it, so a caller that closes ends the HTTPS request too. `Client::get` and `Client::request` need a `Checked`, and the resolver of `ureq` in them knows only that host and those addresses. So `ureq` never resolves a name, and a request for another host or for an IP address sends nothing. `ureq` takes the end of the connection as the end of a body that has neither a content length nor chunks, so a cut body looks complete. The client refuses such an answer. The client uses the `ring` provider and the system's certificate store, read by `rustls-native-certs`, so no `webpki-roots`. For many files from one host, `Client::session` gives a `Session`, which `copy-fetch` uses. It keeps one connection, writes each body to a writer and follows one redirect to the same host. A redirect to another host sends nothing, because the resolver has no address for it. `crates/fetch` keeps a setup of its own, because it follows redirects and uses the system's resolver for the sources that the operator chose. `crates/https/tests/client_tests.rs` shows that a request without a checked address and a redirect fail, that an answer with neither a content length nor chunks fails, and that a proxy variable in the environment changes nothing. Slots and address locks use `std::fs::File::try_lock`, and the namespace uses `/usr/bin/unshare` and `/usr/sbin/ip`, so neither needs a new crate or an `unsafe` block. The test DNS servers are own code over `domain::dns::proto` and a socket on 127.0.0.1, so no DNS server crate is added.

**Crate order,** each depending only on those before it: `evidence`. `protocol` (the check library). `advisories` (the check library). `checks` (adds the outside loader and the template-set loader). `domain` (new library: resolver, proof, classes, mail rules, allowlist, probe protocol, line reader, reasons, built-in data, and the domain state folded from the record). `https` (new library). `lookup` (new: `seawall-lookupd`). `gateway`. `executor`. `probe` (new: `seawall-probe`). `cli`. `range-stubs` (new: `seawall-stub-ct` and `seawall-stub-echo`). `data-tool` (new: `seawall-data`). `range-test` (the check library).

**Run ids.** A run id is the `corr` of the run's lines, in the form that the check library gives the `corr` of a check run, made by `domain::runs::new_run_id()` from `rand`. "Record" uses the check library's form.

### Reuse

**The SSH client.** `crates/gateway/src/ssh.rs`, exported by `crates/gateway/src/lib.rs` as `pub mod ssh`, holds the connection code for the targets and for the probe. The probe client is not built yet. The interface of `ssh.rs`:

```rust example
pub struct SshConfig {
    pub host: String, pub port: u16, pub user: String,
    pub key: Arc<PrivateKey>, pub pinned: PublicKey,
    pub connect_timeout: Duration,          // TCP connect and SSH handshake. read.rs: CONNECT_TIMEOUT
    pub inactivity: Duration,               // a session with no bytes for this long ends
    pub keepalive: Option<(Duration, usize)>, // None for targets; Some((5 s, 3)) for the probe
}
pub async fn connect(cfg: &SshConfig) -> Result<SshConnection, SshError>;
impl SshConnection {
    pub async fn exec(&mut self, command: &str, stdin: Option<&[u8]>, stdout_limit: usize,
                      stderr_limit: usize, end: Instant) -> Result<Ran, RunFail>;
    pub async fn exec_lines(&mut self, command: &str, stdin: &[u8], limits: LineLimits,
                            on_line: impl FnMut(&[u8]) -> ControlFlow<()>) -> Result<Option<u32>, SshError>;
    pub async fn close(self);
}
pub struct LineLimits { pub max_line: usize, pub max_total: usize, pub idle: Duration, pub total: Duration }
pub enum SshError { Unreachable { detail: String, closed_early: bool, no_answer: bool },
                    HostKeyMismatch { offered: String }, AuthRefused,
                    Timeout, OutputTooLarge, LineTooLong, Closed, Protocol(String) }
pub struct Output { pub exit: Option<u32>, pub stdout: Vec<u8>, pub stderr: Vec<u8> }
pub struct Ran { pub output: Output, pub timed_out: bool, pub opened: bool }
pub enum RunFail { NotStarted(String), TooLong(usize) }
```

`SshError::reason()` gives `unreachable`, `host_key_mismatch`, `auth_refused`, `timeout`, `output_too_large`, `line_too_long`, `closed` or `protocol`. `ssh.rs` turns on TCP_NODELAY for every session, to a target and to the probe.

*   **Connect.** `connect` makes one attempt. A connect that passes `connect_timeout` is `unreachable`, and `timeout` is only for a command. `closed_early` says that the server refused, reset or closed the connection before it showed a host key. `connect_again` in `read.rs` tries only such a connection again. Each address of the server gets an equal share of the time that is left, so one silent address does not use up all of it. `no_answer` says that nothing came back from any address: the connect timed out after at least 3 seconds, or on Linux the error queue of the socket holds "host unreachable" from another sender than the server. `connect_timeout` does not cover the sign-in: `inactivity` ends a silent one, and each caller has a limit of its own.
*   **Keepalive.** `keepalive` maps to `russh`'s `client::Config::keepalive_interval` and `keepalive_max`. A lost connection is found after the interval times the number of unanswered keepalives plus one. A number of 0 turns the detection off, and the client still sends keepalives. The client does not see a blocked write to the socket that way, and only `inactivity` ends it. A session in such a write does not read either.
*   **`exec`** serves the target reads and the executor. It has a limit for stdout and one for stderr, and an end instant. It writes `stdin` while it reads the output, and the end of input follows. It returns the output that arrived before that instant, because a batch keeps the entries that arrived. `RunFail` and `opened` tell a command that did not start from one that timed out. A command that the server refuses did not start. The read of `inspect` uses `exec_last`, which runs a command in the same way and leaves out only its own close of the channel after an early end, because the end of the session follows and closes it. A server that sends the exit status and leaves the channel open still holds the result, until the end instant at the latest.
*   **`exec_lines`** writes `stdin` while it reads the output, keeps the channel's input open, and hands each output line to `on_line`. `Break` ends the command's channel, and `close` ends the session. A dropped call sends nothing, so its caller ends the session. The caller also ends it after a `timeout` of the channel open, because a channel that the server confirms later stays open.
*   **Limits of `exec_lines`.** `max_line` counts the bytes before the line feed. `max_total` counts every byte of stdout and stderr, and the lines before that limit are handed over first. stderr is dropped. `idle` is the time with no byte of output, and a keepalive answer does not restart it. `total` starts at the call. The probe client sets it to the session's time limit plus 30 seconds. For either time, `Duration::MAX` sets no limit. `on_line` can still be busy when a time runs out, and on a runtime with one thread the session reads nothing meanwhile. So the run then takes messages of the channel for at most 250 ms more, up to 128 of them. An exit status, a refusal or the end of the channel among them gives the result. Without one, the run is a `timeout` and their lines are not handed over.

How a run of `exec_lines` ends:

| End | Result |
| --- | --- |
| The channel closed after an exit status | The exit status |
| `on_line` returned `Break` | `None`, and no later line is handed over |
| `idle` or `total` passed after an exit status, or at most 250 ms before one | The exit status |
| `idle` or `total` passed with no exit status | `timeout` |
| A line over `max_line` | `line_too_long` |
| Output over `max_total` | `output_too_large` |
| An exit status after a last line with no line feed | `protocol` |
| The channel or the session ended with no exit status, or the session had ended before the call | `closed` |
| The server refused the channel or the command | `protocol` |

`read.rs` is built on `ssh.rs` and holds what belongs to a target. Its public items are `READ_USER`, `CONNECT_TIMEOUT`, `CALL_TIMEOUT`, `SCAN_CALL_TIMEOUT`, `RETRY_PAUSE`, `MAX_OUTPUT`, `BATCH_TIMEOUT`, `SCAN_BATCH_TIMEOUT`, `MAX_BATCH_OUTPUT`, `MAX_DETAIL`, `ReadError` with its `Deadline` variant, `reason` and `detail`, `command`, `outcome`, `load_key`, `session_config`, `Connection` with `disconnect`, `Output`, `RunError`, `connect`, `connect_again` with `Attempts`, `run_command`, `gate_checksum`, `inspect`, the batch read `inspect_batch` with `inspect_batch_within`, `call_timeout`, `channel_timeout`, `batch_output_limit` and `missing_read`. The files that use it are `crates/executor/src/main.rs`, `crates/gateway/src/main.rs`, `health.rs`, `check_flow.rs`, `limits.rs` and `crates/gateway/tests/gateway_tests.rs`. `crates/gateway/tests/support/ssh_server.rs` accepts a user that the test names and runs a script of steps for a command, so it also plays the probe in `crates/gateway/tests/ssh_tests.rs`.

**The probe key writer.** `write_key_pair(created: &mut Vec<Created>, keys: &Path, folder: &str, owner: Owner, name: &str, comment: &str) -> Result<String, String>` in `crates/cli/src/commands/init.rs` writes `<keys>/<folder>/<name>` (mode 0600, owned by `owner`) and `<keys>/<name>.pub` (mode 0644, root), and returns the public key line. The folder must exist: the function never creates it and never changes its owner or mode. `write_install` creates `gw/` and `exec/` (mode 0700, owned by the service user) itself, each right before its call for `read` and `write`. That create refuses a folder that exists, so two runs of `init` at the same time never share a folder that the rollback of one of them then cannot remove. `seawall probe key`, in `crates/cli/src/commands/probe.rs`, calls the function once with `folder = "gw"`, the gateway user, `name = "probe"` and `comment = "seawall-probe"`, then syncs the key folder. It refuses, in this order, with `not_initialised` when `<etc>/installation` is missing, with `not_initialised` when `<keys>/gw/` is missing or not a folder, with `already_exists` when either file exists, also as a link to nothing, with `unknown_user` when the gateway user does not exist, and with `wrong_user` when that user does not own `<keys>/gw/`. `init` writes `<etc>/installation` last. Until then it can still fail, and its rollback cannot remove a `gw/` that holds a probe key. A key of another user than the owner of `gw/`, which has mode 0700, is one that the gateway cannot read. A look that fails for another reason than a missing file is `io_error`, before anything is written. `init` and `probe key` share one rollback, which removes only what the run itself created. `gw/` exists already for `probe key`, so its rollback removes only the two files. A run that is killed can leave one or both files. The next run refuses with `already_exists`, because it cannot tell such a file from a key in use, and `docs/install.md` gives the repair.

**Other reuse.** `scope::parse_host_key` also parses `[probe].host_key`. `crates/domain/src/line.rs` is the bounded line reader of the lookup socket and the probe's input. `ssh.rs` applies the same rule to the output of a channel, because the reader that `russh` gives for a channel drops the exit status and the stderr. `checks::Library::built_in()` gives the inside ids for `related_inside`. The CIDR validators of `crates/checks` stay for the helper's comma-separated form, a different grammar.

### Test hooks

All test hooks sit behind one Cargo feature, `test-ranges`. `domain` defines it. `lookup` defines `test-ranges = ["domain/test-ranges", "https/test-ranges"]`, and `https`, `gateway`, `probe`, `cli` and `range-stubs` each define `test-ranges = ["domain/test-ranges"]`. Only a `[features]` table names it: no dependency entry in any manifest enables it, so a normal build of the workspace never has it. The release build of `docs/install.md` and `probe/install.md` (`cargo build --release --locked`) leaves it off. Only the range's `builder` turns it on. A build with the feature writes `"test_ranges":true` in `hello` and in every run `intent` line, so a record from such a build shows it.

| Hook | Crate | Unlocks |
| --- | --- | --- |
| Reserved-block exceptions | `domain::net` | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32. Never 127.0.0.0/8, ::1, 169.254.0.0/16, fe80::/10 or multicast |
| `--root-hints <file>` | `lookup`, `probe`, `gateway` (for `data_sha256` only) | The resolver's root servers |
| `--ct-crtsh-url <url>`, `--ct-certspotter-url <url>`, `--rdap-url <url>` | `lookup` | The stub's three ports. Each takes a base address, and `--rdap-url` replaces the registry of every address, also a reserved one. `--ct-certspotter-url` needs `--certspotter`. The host must be a DNS name. In the range it is `stub-ct.range-infra`, a name in the root zone |
| `Sources::with_times(<times>)` | `lookup` library API, under the feature | Shorter time limits for `ct` and `rdap`. No argument of the program sets them |
| `--provider-list <dir>` | `gateway`, `lookup`, `probe`, `cli` | The range's provider list |
| `--lapse-seconds <n>`, `--overdue-seconds <n>`, `--retry-delay-seconds <n>` | `gateway`, `cli` | The lapse interval, the age of an `overdue` mark and the wait before the retry pass. Built is `--lapse-seconds` of the gateway, from 1 to 3600 |
| `ResolverConfig` with root socket addresses and ports, a socket for each server address, and shorter time limits | `domain` library API, under the feature | Test DNS servers on 127.0.0.1 and ::1 with free ports. The policy checks the server address and the socket |
| `Policy::loopback_for_tests()` | `domain` library API, under the feature | 127.0.0.1 and ::1 for the crates' own tests. No binary calls it: `crates/domain/tests/policy_use.rs` fails when a file under any `src/main.rs` or `src/bin/` of the workspace names it |
| `ProbePaths` | `probe` library API | The paths of the allowlist, limits, egress file and state folder, for tests in a temporary folder |
| `Checked::for_tests(<host>, <addresses>)` | `https` library API, under the feature | Addresses without a lookup and without the policy, for a server on 127.0.0.1. A test CA needs no hook, because `Client::new` takes the authorities. The range installs its CA in the system store |

Each new program has a `src/lib.rs` with the logic and a thin `src/main.rs` that parses the arguments, so the tests call the library. Without the feature, each test argument is a usage error.

**Which pass runs each test file.** `scripts/check.sh` runs the workspace's tests without the feature (step `test`) and the hook crates' tests with it (step `test-ranges`). A file that needs a hook starts with `#![cfg(feature = "test-ranges")]`, so it compiles to nothing in the first pass. A file that checks the hooks are off starts with `#![cfg(not(feature = "test-ranges"))]`. Every other file compiles in both builds, which the table calls "both". A test of both builds runs once, in step `test`, on the build that ships: step `test-ranges` leaves out every test that step `test` ran (owner, 2026-12-23). So an assertion that needs the feature goes into a test that exists only with the feature, under a name of its own. Two forms never run in `scripts/check.sh`: the branch for the feature of a `cfg!(feature = "test-ranges")` in a test of both builds, and the second of two tests of one name behind `cfg(not(feature = "test-ranges"))` and `cfg(feature = "test-ranges")`.

| Test file | Pass | Why |
| --- | --- | --- |
| `crates/domain/tests/dns_tests.rs`, `proof_tests.rs` | with | A test DNS server on 127.0.0.1 through `ResolverConfig` and `loopback_for_tests` |
| `crates/domain/tests/net_tests.rs`, `policy_use.rs`, `state_tests.rs`, `decision_tests.rs`, `mail_tests.rs`, `classify_tests.rs`, `ct_tests.rs`, `rdap_tests.rs`, `allowlist_tests.rs` | both | Parsing and rules only. `net_tests.rs` checks the test blocks of the build with the feature in `the_loopback_policy_adds_two_addresses`, which only that build has |
| `crates/https/tests/client_tests.rs` | with | A local HTTPS server through `Checked::for_tests` |
| `crates/lookup/tests/lookup_tests.rs` | with | Test DNS servers on 127.0.0.1 |
| `crates/lookup/tests/source_tests.rs` | with | A test DNS server and three local HTTPS servers on 127.0.0.1 |
| `crates/lookup/tests/service_tests.rs` | both | The program on a socket in a temporary folder. Only its test of `--root-hints` needs the feature |
| `crates/gateway/tests/scope_domain_tests.rs`, `lookup_client_tests.rs`, `ssh_tests.rs`, `domain_tests.rs`, `probe_link_tests.rs`, `plan_tests.rs`, `active_tests.rs` | both | The fake lookup service on a Unix socket and the SSH test server, which also plays the probe, need no hook. In `scope_domain_tests.rs`, `a_range_in_a_test_block_needs_the_feature` exists only without the feature, and `a_range_in_a_test_block_with_the_feature` only with it |
| `crates/gateway/tests/lapse_tests.rs` | with | `--lapse-seconds` |
| `crates/probe/tests/probe_tests.rs`, `active_tests.rs`, `nuclei_tests.rs` | with | Local listeners on 127.0.0.1 |
| `crates/probe/tests/tls_hello_tests.rs` | both | Bytes against fixtures |
| `crates/range-stubs/tests/range_files_tests.rs` | with | The root hints and the provider list of the range hold addresses that only the feature allows |
| `crates/data-tool/tests/*.rs` | without | `data-tool` has no such feature and is not in the step `test-ranges` |
| `crates/cli/tests/cli_tests.rs`, `crates/range-stubs/tests/stub_ct_tests.rs`, `crates/checks/tests/*.rs`, `crates/evidence/tests/*.rs` | both | No hook |
| `crates/gateway/tests/test_hooks_off.rs`, `crates/lookup/tests/test_hooks_off.rs`, `crates/probe/tests/test_hooks_off.rs`, `crates/cli/tests/test_hooks_off.rs` | without | Each test argument is a usage error, and 10.0.0.1 is refused as reserved |

**The steps in `scripts/check.sh`.** Two steps run after the shell tests, in this order, and AGENTS.md "Build and test" lists them. A selected run has `test-ranges` only when the change can affect one of its crates, and `feature-leak` only when it runs everything:

*   `test-ranges`: `cargo clippy --locked --all-targets -p domain -p https -p lookup -p gateway -p cli -p range-stubs --features domain/test-ranges,https/test-ranges,lookup/test-ranges,gateway/test-ranges,cli/test-ranges,range-stubs/test-ranges -- -D warnings`, then `cargo test --locked` with the same packages and features. The runner `xtask test-run` leaves out the tests that the step `test` ran. `probe` joins the list in part two, when it has the feature (not built yet).
*   `feature-leak`: `cargo metadata --format-version 1 --locked --no-deps`, piped to a `jq -e` query. It fails when any dependency entry of any workspace manifest, normal, dev or build, enables `test-ranges`, and when any other feature enables it, such as `default`. It holds the feature `test-faults` of the gateway to the same rule ([check_library_profiles.md](check_library_profiles.md), "The test clock and the test-only switches"). It also fails when `cargo metadata` fails. It stays shell because it is one query of Cargo's own data.

### Publishing the active-checks record

The owner decided on 2026-12-18 that the record of the active-checks stage is public and permanent: an asset of a GitHub release, not a workflow artifact that expires. The record comes from the domain range, so it holds only the range's test names and addresses, written by a build with `test-ranges` (`"test_ranges":true` in each run `intent` line), and no key material ("Record"). Publishing it shows no real host.

**Where the record is.** The range test writes the export to `$SEAWALL_RANGE_DIR/domain/export/record-active-checks/`: `record/` from `seawall evidence export` and `last-fingerprint` from `seawall evidence anchor`, both run in `tool` before `down.sh`. `down.sh` keeps `export/` ("Test range for domain assessment").

**Two workflows.** The `integration` job has a read-only token and no secrets (AGENTS.md, "The integration check"), and a release needs `contents: write`. So the work is split:

1.  **`.github/workflows/integration.yml` (a gate file).** In the leg `domain` of the matrix job `range`, a step `Upload active-checks record` runs after `scripts/check-integration.sh` when `github.workflow` is `daily`, `github.ref` is `refs/heads/main` and the script's last line is `check-integration.sh: PASS range`. The workflow has no run on a push to `main`. The workflow `daily` calls it every day and always runs the leg `domain`, and a called workflow sees the `github` context of its caller. It uses `actions/upload-artifact`, pinned by commit SHA, with `name: domain-record-active-checks`, `path: ${{ runner.temp }}/seawall-range/domain/export/record-active-checks/`, `if-no-files-found: error` and `retention-days: 7`. The artifact only carries the record to the second workflow.
2.  **`.github/workflows/domain-record.yml` (new, workflow `domain-record`, job `publish`).** Started only by hand (`workflow_dispatch`) with one input, `run_id`. The job runs on `ubuntu-26.04` only when `github.ref` is `refs/heads/main`, with `permissions: {contents: write, actions: read}` and `GH_TOKEN: ${{ github.token }}` in its environment. Its steps:
    1.  `Check run` (id `run`): `gh run view "$RUN_ID" --repo "$GITHUB_REPOSITORY" --json workflowName,event,headBranch,conclusion,headSha` must show the workflow `daily`, the event `schedule` or `workflow_dispatch`, the branch `main` and the conclusion `success`. It writes `head_sha` to the step's outputs. Any other run stops the job.
    2.  `Checkout`: `actions/checkout`, pinned by commit SHA, with `ref` set to the `head_sha` output and `persist-credentials: false`.
    3.  `Check tag`: `gh release view domain-record-active-checks` must fail. A published record is never replaced.
    4.  `Download`: `gh run download "$RUN_ID" --name domain-record-active-checks --dir record-export`.
    5.  `Verify`: `python3 scripts/verify_chain.py --anchor record-export/last-fingerprint record-export/record` prints `verify_chain: OK <fingerprint> anchor matches` and exits 0.
    6.  `Package`: `domain-record-active-checks.tar.gz` with `record/`, `last-fingerprint`, a copy of `scripts/verify_chain.py` at the checked-out commit, and `VERIFY.txt`, which names the commit, the URL of the daily run, the fingerprint, and the command `python3 verify_chain.py --anchor last-fingerprint record` with its expected output. Then `domain-record-active-checks.tar.gz.sha256` from `sha256sum`.
    7.  `Publish`: `gh release create domain-record-active-checks --target <head_sha>` with both files, and release notes that repeat `VERIFY.txt`.

`domain-record.yml` is not a gate file: no pull request check runs it, and it runs only from `main`, where every change to it has passed review and the gate. AGENTS.md gets a paragraph on it next to `ci.yml` and `release.yml`.

**The artifact's 7 days.** The owner or the coordinator dispatches `domain-record` within 7 days of the daily run on `main` that uploaded it. After that, `gh run rerun <run_id>` of that daily run runs the same commit again and uploads the artifact again, and the dispatch uses the same `run_id`.

### The legal sign-off

The active checks ship only after the lawyer's review (Q3). A signed commit does not survive the squash merge, so the signature is a file beside the text it signs:

*   `docs/legal-review.md`: the date of the lawyer's review, the SHA-256 of the lawyer's signed letter that the owner keeps outside the repository, the SHA-256 of `docs/authorisation.md` and of this document as reviewed, and each change the review asked for, made.
*   `docs/legal-review.md.sig`: the owner's detached SSH signature of that file, made by the owner alone with `ssh-keygen -Y sign -f <owner key> -n seawall-legal docs/legal-review.md`. Nobody else signs, and no agent holds the key.
*   `docs/legal-signers`: an allowed-signers file of one line, `seawall-owner namespaces="seawall-legal" <owner public key>`, as `ssh-keygen -Y verify` reads it.

`crates/domain/tests/legal_review.rs` (step `test`) checks that the three files exist, that `docs/legal-signers` has exactly that one line, that the signature verifies for the principal `seawall-owner` and the namespace `seawall-legal` with `crates/protocol`'s SSHSIG verification, and that the SHA-256 that `docs/legal-review.md` records for `docs/authorisation.md` is the file's current SHA-256. So a change to the template fails `scripts/check.sh` until the lawyer has reviewed it and the owner has signed a new review. The test also holds the SHA-256 fingerprint of the owner's key as a constant, so replacing the key takes a change to both files.

**The two files are gate files.** The owner decided on 2026-12-18 that `docs/legal-signers` and `crates/domain/tests/legal_review.rs` join the gate files of AGENTS.md rule 8, because a change to either can make the sign-off pass without the owner. The change that adds them also adds them to every place that lists the gate files on `main` today:

*   `scripts/merge.sh`: the array `gate_files` and the comment above it, which says that test files are not gate files and now names this one test as the exception, with the reason.
*   `scripts/tests/test_merge_gate.sh`: for each of the two files, a change without a `## Gate changes` section in the pull request body is refused, and one with the section and the owner's `Accepted by: owner <full sha>` comment passes.
*   `.github/workflows/integration.yml` is not in the list: the two files decide the sign-off, not the integration check.
*   `.agents/task.json`: the list `gate_files`, which the runner of the global task skill reads, so the runner reports a change to either file in `gate_files_changed`.
*   AGENTS.md: the gate-file bullet of "The integration check" and the paragraph before the conditions of `scripts/merge.sh`, which says "These three files are the gate files". Both name the five files and say why the two new ones are gates.
*   `scripts/README.md`: the rows of `merge.sh` and `lib/git-env.sh` where they name the gate files.


The SSHSIG verification of `crates/protocol/src/sshsig.rs` takes the namespace as an argument in `verify_in`, and `verify` calls it with `seawall-plan`. That argument is the only change of domain assessment to `crates/protocol`.

### Target Files to Create/Modify

Where part two changes a file again, the entry says what part two adds.

#### 1. Repository root and CI

*   `Cargo.toml` (Modify): `members` adds `crates/domain`, `crates/lookup` and `crates/range-stubs`, `crates/https` and `crates/data-tool`  and `crates/probe`, keeping the check-library members.
*   `Cargo.lock` (Modify): the crates of "Dependencies".
*   `deny.toml`: no change (the trial of "Dependencies"). A change whose `cargo deny check` fails does not merge.
*   `AGENTS.md` (Modify): the first paragraph's list of designs. "Build and test": the items `test-ranges` and `feature-leak` of "Test hooks" after the last item, `-p probe` in the first. "The integration check": the domain range, its run folder, `SEAWALL_INTEGRATION_PART` and the FAIL step `domain <case>`, and a paragraph on `.github/workflows/domain-record.yml` next to `ci.yml` and `release.yml`. The gate-file bullet and the gate paragraph before the conditions of `scripts/merge.sh` name `docs/legal-signers` and `crates/domain/tests/legal_review.rs` ("The two files are gate files").
*   `scripts/merge.sh`, `scripts/tests/test_merge_gate.sh`, `.agents/task.json` and `scripts/README.md` (Modify): the two new gate files of "The two files are gate files".
*   `README.md` (Modify): the claims: checks of a domain from DNS, and the sentence "No testing from outside the organisation's network" replaced by what the probe does.
*   `llms.txt` (Modify): this design. The crate count, and the READMEs of the new crates: `crates/domain/`, `crates/lookup/` and `crates/range-stubs/`, `crates/https/` and `crates/data-tool/`, `crates/probe/` and `probe/install.md`.
*   `.github/workflows/integration.yml` (Modify, a gate file: each change needs `## Gate changes` in its pull request body and the owner's `Accepted by: owner <full sha>` comment, AGENTS.md rule 8). Installs `docker.io` and `docker-compose-v2` from the runner's distribution when `docker compose version` fails, and gives the leg `domain` 60 minutes. For a run of the merge queue, the limits of the jobs `plan`, `range`, `passed` and `integration` together stay below the 90 minutes that the queue waits for a check. The job `programs` runs at the same time as `range` and has a shorter limit, so it adds nothing to that sum. The leg `domain` of the matrix job `range` runs `check-integration.sh` with `SEAWALL_INTEGRATION_PART=domain`. [check_library.md](check_library.md), "CI size", names the other legs. On a pull request, the leg `domain` runs when a file changed that the domain range can read. It always runs in the daily run and before a release, and in the merge queue unless every case passed on the pull request with the same tree. The job `plan` chooses the legs, and the final job `integration` judges them. Part two adds the step `Upload active-checks record` of "Publishing the active-checks record" to the leg `domain`.
*   `.github/workflows/domain-record.yml` (Create): the workflow `domain-record` of "Publishing the active-checks record".
*   `scripts/check-integration.sh` (Modify), in the check library's form. It reads `SEAWALL_INTEGRATION_PART` (`all`, the default, or a comma-separated list of `aarch64`, `domain` and `machines`. An empty, unknown or repeated entry is `FAIL setup`). With `--plan`, it chooses the legs, and a list between two marker comments holds the files that the domain range cannot read. `xtask range-plan` picks the other parts and has no rule for this leg. With `--result`, it judges the legs, and a list without the leg `domain` fails when the plan needs it, or when the plan does not say why it is left out. After the light-or-heavy step, when the part has `domain`, the step `domain` runs `cargo run --release --locked -p range-test -- --suite domain --run "$dir/domain"` before `range/up.sh`, under the same `EXIT` trap. On a FAIL its step is `domain <case>` from the range test's last line (`domain` alone when the line is missing). The machine steps then run when the part has `machines`. Both run folders are checked at setup, for every part, and each again before its own step: an existing one is `FAIL setup`. `finish` runs `range/down.sh` only when `$dir/run/owner` holds the token of this run, and `range/domain/down.sh` only when `$dir/domain/run/compose.env` holds it. The logs of an earlier domain run are removed before the step `domain`. On a failure it prints the last 50 lines of each `$dir/domain/logs/*.log` besides the machine logs. The last line stays `check-integration.sh: PASS range` or `FAIL <step>`. It stays shell because it only orders the range programs.
*   `scripts/tests/test_check_integration.sh` (Modify): a stub `cargo` on `PATH` for the domain step. Cases: a failing domain case gives `FAIL domain <case>` and runs no `range/down.sh`. `SEAWALL_INTEGRATION_PART=machines` starts no domain step. `domain` starts no `range/up.sh`. An unknown or repeated part gives `FAIL setup`. A light change starts no range. A change of a domain file plans the leg `domain`, and a change that the domain range cannot read does not. A list of legs without a planned leg `domain` fails.
*   `scripts/check.sh` (Modify): the steps `test-ranges` and `feature-leak` of "Test hooks", `-p lookup`, `-p gateway`, `-p https`, `-p probe`.

#### 2. `crates/evidence/` and the verifier

*   `crates/evidence/src/event.rs` (Modify): version 3 is one of the versions up to `VERSION`, which is 5, and `MIN_VERSION` stays 1. `Kind` adds `Proof` and `Discovery`. `State` adds `Proved`, `NotProved`, `Completed` and `Stopped`. The version-3 lists hold the version-2 lists plus these, with the rules of "Record".
*   `crates/evidence/src/lib.rs`: no change. Its per-version check reads the lists of `event.rs` and accepts every version up to `VERSION`.
*   `crates/evidence/src/writer.rs`: no change of its logic. It resumes a chain whose last line has any version from `MIN_VERSION` to `VERSION`.
*   `crates/evidence/tests/chain_tests.rs` and `crates/evidence/tests/sample/v3/` (Modify and Create, part one): `sample/v1/` and `sample/mixed/` stay frozen. `sample/v3/` is `sample/mixed/` resumed by the version-3 writer with a line of each new kind and state (a `proof` with no state, one `proved`, one `not_proved`, a `discovery`, an outside `check`, an `outcome` `completed` and one `stopped`). A test checks that its first lines equal `sample/mixed/` byte for byte. `sample/v3/` and `sample/v4/` are frozen too, and `EVIDENCE_BLESS=1` rewrites only the version 5 part of `sample/v5/`. New cases: a v2 line with kind `proof`, a v2 `outcome` `completed`, a v3 `outcome` `proved`, a `v` above `VERSION`, and a writer that resumes after a v2 line. The lists of each version are `Kind::exists_in` and `Kind::allows` in `crates/evidence/src/event.rs`.
*   `scripts/verify_chain.py` (Modify): the version-3 table, with the same rules as the crate. It stays Python, the record's independent verifier.
*   `scripts/tests/test_verify_chain.sh` (Modify): the verifier on the new sample, on a copy with one edited v3 line, and on a copy whose v2 line has kind `proof`.
*   `docs/evidence-schema.md` (Modify): version 3, the new kinds and states, and the fields of each new line.

#### 3. `crates/checks/` and `checks-library/`

*   `crates/checks/src/outside.rs` (Create): the outside file loader of "Outside checks", `parse_outside(file_name, text, inside_ids)`: the passive observations with their values and not-checked values, the placeholder check, and the refusal of `applies`, `ports` and `paths` on a passive file. `OutsideLibrary` holds the built-in files, the labels and the DKIM selectors. `state_of` gives the state of a result and `line_state` that of a check line. Not built yet: the active observations, `nuclei_templates` among them, the rules of `applies`, `ports` and `paths` for an active file, and the check of a port against `ports.toml`.
*   `crates/checks/src/library.rs` (Modify): `Library::ids()`, the inside ids that the outside loader takes.
*   `crates/checks/src/lib.rs` (Modify): exports the outside loader. The inside format does not change.
*   `crates/checks/tests/outside_format_tests.rs` (Create): an unknown key, a missing key, a bad id, a file name other than `<id>.toml`, an unknown observation, a phase or scope that does not fit the observation, an empty `finding`, a finding value the observation does not have, a not-checked value as a finding, `applies`, `ports` or `paths` on a passive file, a text that is empty or too long, an unknown placeholder, `related_inside` to a missing id, each wrong line of a list of names, and the state of a line for each order of its results. Not built yet: a port not in `ports.toml`.
*   `crates/checks/tests/outside_library_tests.rs` (Create): loads every file of `checks-library/outside/` with the ids of `Library::built_in()`, and holds each passive file to the table "The outside checks of domain assessment", the passive observations to the table "Observations", `labels.txt` to 50 distinct labels and `dkim-selectors.txt` to 20 distinct selectors. Not built yet: the active files against the table, and `ports.toml` to the 47 ports.
*   `crates/checks/src/nuclei.rs` (Create): the template-set loader, its rules and the text form of the file.
*   `crates/checks/tests/nuclei_templates.rs` (Create): the rules of the template set.
*   `checks-library/outside/` (Create): `spf-missing.toml`, `spf-permissive.toml`, `spf-lookup-limit.toml`, `dmarc-missing.toml`, `dmarc-weak.toml`, `dkim-weak.toml`, `mta-sts-missing.toml`, `caa-missing.toml`, `spoofing-risk.toml`, `cname-dangling.toml`, `labels.txt` and `dkim-selectors.txt`. Not built yet: `port-exposed.toml`, `ssh-auth-methods.toml`, `tls-old-protocol.toml`, `tls-weak-cipher.toml`, `tls-certificate.toml`, `http-security-headers.toml`, `exposed-file.toml`, `smtp-starttls.toml`, `mail-access-starttls.toml`, `dns-zone-transfer.toml`, `mta-sts-policy.toml`, `ports.toml`, `admin-panel-exposed.toml`, `default-page.toml` and `known-version.toml`.
*   `checks-library/nuclei/templates.toml` (Create): the reviewed template set. It holds no template yet.
*   `checks-library/providers/root-hints.txt` (Create). `ranges.txt`, `cname-suffixes.txt`, `rdap-ipv4.json`, `rdap-ipv6.json` and `date` (Create).
*   `checks-library/README.md` (Modify): the outside files, the provider list and the rule that `seawall-data providers` runs before each release.

#### 4. `crates/domain/`

*   `crates/domain/Cargo.toml` (Create): `protocol`, `hickory-proto`, `ipnet`, `rand`, `serde`, `serde_json`, `sha2`, `toml`, `tokio`, `base64ct` and `spki`, and `checks` for its tests. The feature `test-ranges`.
*   `crates/domain/README.md` and `src/lib.rs` (Create).
*   `crates/domain/src/net.rs` (Create): the reserved blocks, the address policy, the test exceptions and `loopback_for_tests`.
*   `crates/domain/src/line.rs` (Create): the bounded line reader.
*   `crates/domain/src/reasons.rs` (Create): the closed list of "Reasons", so far with the reasons that built code uses.
*   `crates/domain/src/dns.rs` (Create): the resolver of "The lookup service": root hints, the acceptance rules, the limits, the per-run delegation cache, random query ids and source ports, UDP with TCP after a truncated answer, and `ResolverConfig`.
*   `crates/domain/src/lookup.rs` (Create): the request and response types of the lookup socket and their limits.
*   `crates/domain/src/servers.rs` (Create): the search for every authoritative name server of a name, and `resolve_agreed`.
*   `crates/domain/src/proof.rs` (Create): the token, the DNS proof check, its verdict and the lapse interval, and the address, the size limit and the content rule of the proof file.
*   `crates/domain/src/state.rs` (Create): the state of each domain folded from the lines of the record: token, latest proof result and lapse, with a shorter lapse interval under the feature. The caller reads the record with `evidence::read_chain` and hands over its lines. Not built yet: authorisation, hosts, confirmations, overrides, exceptions, the latest run of each kind and the `overdue` and stale marks.
*   `crates/domain/src/hosts.rs` (Create): the form of a `discovery` line, the last line of each host of a domain, the rule for when a host needs a new line, and the reasons that can pass. `crates/domain/tests/hosts_tests.rs` (Create).
*   `crates/domain/src/classify.rs` and `mail.rs` (Create): the host classes, and the SPF, DMARC, DKIM, MTA-STS, CAA, alias and spoofing rules of "Outside checks".
*   `crates/domain/src/ct.rs` and `rdap.rs` (Create): the CT answers and paging, and the RDAP bootstrap and answers.
*   `crates/domain/src/data.rs` (Create): the built-in data files, the file grammar of "Host classes and the provider list", and `data_sha256` over the files in use under their logical names. `crates/domain/src/runs.rs` (Create): run ids.
*   `crates/domain/src/allowlist.rs` and `protocol.rs` (Create): the allowlist's rendering, sections and section hashes, parsing, the review search of "Reviewing a new file", and the probe's request and response lines. Not built yet: the address decision.
*   `crates/domain/tests/dns_tests.rs`, `net_tests.rs` and `policy_use.rs` (Create): a referral chain, a missing glue record, an out-of-bailiwick record, a wrong source address, a truncated answer, a timeout, an oversized message, a CNAME loop, each limit. Each reserved block refused, the test blocks with the feature, never link-local or loopback from a binary.
*   `crates/domain/tests/proof_tests.rs` and `state_tests.rs` (Create): every server holds the token, one lacks it, one is silent, replies that cannot be trusted, a CNAME followed once, a second CNAME refused, which servers are asked, each limit. `resolve_agreed`: servers that agree and that differ, a server without a usable answer, an alias. The lapse rule, the lines that the fold refuses, and many domains in one record. Not built yet: the folded state of each pair from several sessions and parts, and the `overdue` mark.
*   `crates/domain/tests/mail_tests.rs` and `classify_tests.rs` (Create): each SPF, DMARC and spoofing combination, a 1024-bit and a 2048-bit DKIM key, each failed answer, cut records, and the closed list of observations. A provider address in a declared range and a CNAME to a provider suffix.
*   `crates/domain/tests/ct_tests.rs` and `rdap_tests.rs` (Create): each CT answer form, paging and truncation, a malformed answer, the registry of an address, and the network and the owner from its answer.
*   `crates/domain/src/decision.rs` and `crates/domain/tests/decision_tests.rs` (Create): the domain state of "Signed domain decisions" for each action, its rendering and parsing, the refusal of `'''` and of characters that hide or move text, and verification with `seawall-domain`, tested against committed signatures that `ssh-keygen -Y sign` made.
*   `crates/domain/tests/allowlist_tests.rs` (Create): the version-2 file from signed states, the same decisions give the same bytes, each section hash, damaged files, the chain of the states and the review search. Not built yet: each address decision and refusal of steps 7 to 11 of "Probe protocol (part two)".

#### 5. `crates/lookup/`

*   `crates/lookup/Cargo.toml` and `README.md` (Create): the binary `seawall-lookupd`, the dependencies of "Manifests", and the feature `test-ranges`.
*   `crates/lookup/src/lib.rs` and a thin `src/main.rs` (Create): `--socket <path>` with its own bind ("The lookup service"), `--certspotter`, one request a connection, the limits, the runs, and every operation. `proof_file` is not built yet. `crates/lookup/src/sources.rs` (Create): the CT searches and the RDAP requests, with their turns and time limits.
*   `crates/https/` (Create): `Cargo.toml`, `README.md`, `src/lib.rs` with the client of "One HTTPS client setup", and `tests/client_tests.rs`. The tests and those of `crates/lookup` share the server in `crates/fetch/tests/support/server.rs`.
*   `crates/lookup/tests/service_tests.rs` (Create): the program: the bind, the socket mode, a stale socket, a second instance, a socket with a full backlog, refused lines, early closes, a start after a kill and a refused certificate store.
*   `crates/lookup/tests/lookup_tests.rs` (Create): `resolve`, `resolve_agreed`, `proof_dns` and `end_run` against test DNS servers: the cache of a run, `busy`, a caller that closes, the query rate, and the limits for connections and time.
*   `crates/lookup/tests/source_tests.rs` (Create): `ct` and `rdap` against a test DNS server and local HTTPS servers: a source that fails beside one that answers, a search with Cert Spotter off, the pages and each limit, the turns, the time limits, a caller that closes, the addresses kept for a run, and an address with no registry.
*   `crates/lookup/tests/test_hooks_off.rs` (Create).

#### 6. `crates/gateway/`

*   `crates/gateway/Cargo.toml` (Modify): `domain`, the `tokio` features, and the feature `test-ranges` beside the check library's `test-faults`. No DNS or HTTPS crate: that work is in `seawall-lookupd`.
*   `crates/gateway/src/lib.rs` (Modify): `pub mod lookup_client` and `pub mod ssh`.
*   `crates/gateway/src/scope.rs` (Modify): `[[domain]]`. `[probe]` with `parse_host_key` (not built yet).
*   `crates/gateway/src/runs.rs` (Create): the table of the runs of domains, `discover` and the daily run over the proofs with its waiting place, their lines, the stop and the end of a run. Not built yet: the one-run rule with an active run, the active run of the daily chain, the retry pass.
*   `crates/gateway/src/domain_flow.rs` (Create): `domain_add`, `domain_prove` and the `proof` lines. Not built yet: `domain_draft`, `domain_authorise`, `domain_revoke`, `domain_sign`, the signature checks with the check library's `approvers.rs`. Part two adds `domain_confirm`, `domain_unconfirm`, `domain_override`, `domain_except` and the file proof.
*   `crates/gateway/src/lookup_client.rs` (Create): the client of the lookup socket, its connection and time limits, the second parse of each response, `lookup_unavailable` and `lookup_bad_output`.
*   `crates/gateway/src/passive.rs` (Create): what a passive run asks for its mail and DNS checks, its limits, and the result of each check.
*   `crates/gateway/src/discovery.rs` (Create): the search for the hosts of a domain, the check `cname-dangling`, and the order in which the lines of the hosts are written.
*   `crates/gateway/src/ssh.rs` (Create): the SSH client of "Reuse". `crates/gateway/src/read.rs` (Modify) uses it.
*   `crates/gateway/src/probe_client.rs` (Create): `hello`, the session, the rules of "What the gateway accepts", closing the session on stop.
*   `crates/gateway/src/plan.rs` (Create): "Planning an active run".
*   `crates/gateway/src/active.rs` (Create): `assess` and the active `finding_retest`, the session order and the per-address rule.
*   `crates/gateway/src/main.rs` (Modify): `--lookup-socket` with the default `/run/seawall-lookup/lookup.sock`, and the probe of an existing socket that never waits. `domain_add`, `domain_prove`, `discover` and `domain_daily` with their roles, `--lapse-seconds` under the feature, and the state of the domains built from the record at start and read again only after a panic with its lock held. Not built yet: each other operation with its role and refusals, the other test-hook arguments, including `--root-hints` and `--provider-list` for `data_sha256`, `--probe-key` (part two, read at each probe request), and the stop state also ending probe sessions.
*   `crates/gateway/src/recover.rs` (Modify): a run `intent` with no outcome, or a queued chain, gets `outcome` `unknown` at start, with the domains that have their line of the run.
*   `crates/gateway/README.md` (Modify): the new arguments.
*   `crates/gateway/tests/support/ssh_server.rs` (Modify): the user of the test, and scripts that stream output, wait for input, stop answering or end the session. `crates/gateway/tests/ssh_tests.rs` (Create): the SSH client against that server: lines, each limit, another host key, a refused sign-in, a lost connection, and each end of a run. `crates/gateway/tests/support/fake_lookup.rs` (Create): the fake lookup service. `crates/gateway/tests/support/domain_gateway.rs` (Create): a gateway in a temporary folder with the fake lookup service, and the check of its record with `scripts/verify_chain.py`. `crates/gateway/tests/support/backlog.rs` (Create): a socket with a full backlog, on Linux.
*   `crates/gateway/tests/lookup_client_tests.rs` (Create): the client against the fake lookup service: each kind of response, a bad and an overlong one, no service, a stale socket, a full backlog, an early close, the 90 seconds, the 16 connections, a dropped request, a service that starts again, a client that keeps its side open, and one client on the threads of several runtimes.
*   `crates/gateway/tests/scope_domain_tests.rs` (Create): an unknown key, a duplicate domain, an upper-case name, a trailing dot, a label of 64 characters, a name of 239, a last label of digits, six domains, a range wider than /16 or /48, a range in each reserved block, 65 ranges, a bad selector, a selector whose DNS name is too long, 33 selectors, a file without `[[domain]]` that behaves as before, and with the feature a range in 10.0.0.0/8 and in 2001:db8::/32. Part two adds `[probe]`: a second table, an RSA host key, an unknown key.
*   `crates/gateway/tests/domain_tests.rs` (Create): the role of each operation, the refusals of each in order, a proof against the fake lookup service, `chain_queued`, `stopped`, a restart with an open run and with a queued chain, a missing record, an empty folder, an older copy and a foreign record at the path, the record put back after another folder was there, a lookup response with an unknown key, one over its limit, and no response. A run of `discover`: its exact lines, the request that asks for each record, a failed lookup, servers that contradict each other or disagree, one run at a time, a stop, a restart, a domain that is not proved, the line of each host, a second run that writes only what changed, a CT source that fails, a stop in the search, and a `discovery` line that is not known. Not built yet: the authorisation terms.
*   `crates/gateway/tests/lapse_tests.rs` (Create): the lapse with a short interval, also over a restart and in a run of `discover`, and the values of `--lapse-seconds`.
*   `crates/gateway/tests/probe_link_tests.rs` (Create), `plan_tests.rs` and `active_tests.rs` (Create), with the fake probe: each `probe_mismatch` part and domain, `host_key_mismatch`, `probe_key_invalid`, a bad line, a line over 64 KiB, an unrequested or repeated check id, the session byte cap, each `end` state's mapping, `not_checked` lines after a refusal, a `check` line in the record before the session ends, a stop that closes the session, the plan's parts, `not_current`, `new`, `swept` and order, the retry pass, the refusals of `assess` in order.
*   `crates/gateway/tests/test_hooks_off.rs` (Create).

#### 7. `crates/probe/`

*   `crates/probe/Cargo.toml` and `README.md` (Create): the binary `seawall-probe`, the dependencies of "Manifests", and the feature `test-ranges`.
*   `crates/probe/src/approvals.rs` (Create): `/etc/seawall-probe/approvers`, the checks of step 8 for each domain, and `seen/`.
*   `crates/probe/src/lib.rs` and a thin `src/main.rs` (Create): `serve`, `hello`, `host`, the refusals in order with exit 64, the watch of standard input and of the stop file, the session's time limit, the exit codes, `ProbePaths`. Part two adds the subcommand `nuclei-jail`.
*   `crates/probe/src/limits.rs` (Create): `limits.toml` and its bounds, the rate limiters, the back-off, the share of `total_per_second`.
*   `crates/probe/src/locks.rs` (Create): the session slots and the address locks with `File::try_lock`.
*   `crates/probe/src/egress.rs` (Create): `egress.toml`, the two methods, the port-25 test, `egress.json` with its lock and the 15-minute rule.
*   `crates/probe/src/proof.rs` (Create): the DNS and file proof checks and `proof.json`.
*   The HTTPS client comes from `crates/https`: the probe has no client setup of its own.
*   `crates/probe/src/active/mod.rs`, `ports.rs`, `ssh_methods.rs`, `tls_hello.rs` (hand-written ClientHello and ServerHello parsing), `tls_cert.rs`, `http.rs`, `starttls.rs` (SMTP, POP3 and IMAP), `axfr.rs`, `mta_sts.rs` (Create). The folder is `active/`, not `checks/`, so its paths do not read as the `checks` crate.
*   `crates/probe/src/nuclei/mod.rs`, `jail.rs`, `proxy.rs`, `resolver.rs` (Create): the nuclei child process, method A with `unshare`, `ip` and the relay, method B, the address-checking proxy and the session's resolver.
*   `crates/probe/tests/probe_tests.rs` (Create): each refusal with no connection reaching a test listener (`Policy::loopback_for_tests`). The claim "no packet" belongs to the capture tests. The end of standard input stops a session within 1 second, the stop file, the time limit, the `hello` fields, the line limits, `egress_unknown`, `probe_address_mismatch` and `port25` against a local echo stub, `busy` for a held slot and a held address.
*   `crates/probe/tests/tls_hello_tests.rs` and `check_tests.rs` (Create): the ClientHello bytes of each version and weak group against fixtures, ServerHello parsing with an alert and a malformed message, each check against a local planted and clean server, the read timeouts, and connection rates within the limits by the listener's accept times.
*   `crates/probe/tests/nuclei_tests.rs` (Create): with a stub nuclei program, the fixed argument list, the refusal on a changed SHA-256, the proxy's refusal of an address outside the session, the resolver's answers only for the session's names.
*   `crates/probe/tests/test_hooks_off.rs` (Create).

#### 8. `crates/cli/`

*   `crates/cli/Cargo.toml` (Modify): `domain` and the feature `test-ranges = ["domain/test-ranges"]`, `checks` and `sha2`. The signing uses the `ssh-key` crate that the check library adds to `cli`. `crates/cli/tests/test_hooks_off.rs` (Create).
*   `crates/cli/src/main.rs` (Modify): the commands of "Command line", with the base design's output rules. `seawall uninstall` does what "Non-Functional Requirements" says under Uninstall. The signing steps of "Signed domain decisions", with `domain sign` and `domain submit`.
*   `crates/cli/src/commands/discover.rs` (Create): `discover` and its `--wait`, which follows the record.
*   `crates/cli/src/commands/domain.rs` (Create): `domain hosts`. Not built yet: the other `domain` commands.
*   `crates/cli/src/commands/init.rs` (Modify) and `probe.rs` (Create): `write_key_pair` with the shared rollback, and `probe key` ("Reuse", "The probe key writer").
*   `crates/cli/tests/cli_tests.rs` (Modify): each new command against a fake gateway socket and a record written with the evidence crate, in text and `--json`: accepted, refused, no gateway, a bad response, `--wait` on a run that completes, stops or runs past `wait_seconds`, `guidance` with and without a `scope_target`, `status` with each mark and the allowlist line, `probe allowlist` against a fixture with its review list, `probe key` on an installation of `init`, its refusals, its rollback and runs at the same time, and `uninstall`'s new removals. `crates/cli/tests/test_hooks_off.rs` (Create).
*   `crates/cli/README.md` (Modify).

#### 9. `probe/` 

*   `probe/install.md` (Create): the steps of "The probe (part two)", the build and copy of the binary, `/etc/seawall-probe/approvers` from each approver's `seawall key show`, the allowlist review and install with the `seq` check of "Signed domain decisions", the port-25 step, the limits install, the upgrade with the tool, the removal. Part two adds the nuclei install and the user-namespace check.
*   `probe/README.md` (Create): the files of the folder and the design sections.
*   `probe/limits.toml` (Create): every key of the limits table with its default. Part two adds `nuclei_seconds` and the new defaults.
*   `probe/egress.toml` (Create): the shipped list of "The probe's own address", `[[smtp]]` included.
*   `probe/sshd-seawall-probe.conf` (Create): the keepalive `Match` block, or the global form of A7.

#### 10. `packaging/`

*   `packaging/seawall-lookupd.service` (Create): the unit of "The lookup service". No socket unit.
*   `packaging/sysusers.conf` (Modify): `u seawall-lookup - "Seawall lookup" / /usr/sbin/nologin` and `m seawall-gw seawall-lookup`.
*   `packaging/seawall-daily.service` and `seawall-daily.timer` (Create): `Type=oneshot`, `ExecStart=/usr/local/bin/seawall domain daily`, with the `User=` and `Group=` of `seawall-retest.service`. The timer of "Runs".
*   `packaging/seawall-gatewayd.service` (Modify): `Wants=seawall-lookupd.service` and `After=seawall-lookupd.service`. Not built yet: `ExecStart=` gets `--probe-key /var/lib/seawall/keys/gw/probe` before `--read-key`, so the read key stays the last argument that `test_packaging.sh` checks.
*   `packaging/config.toml`: no change. The proof age (600 seconds), the lapse interval (3600 seconds), the `overdue` age (26 hours), the retry delay (5 minutes) and the provider list's age (90 days) are constants of `domain`, so the check library's `config.rs` gets no key from domain assessment.
*   `scripts/tests/test_packaging.sh` (Modify): `seawall-lookupd.service` has `User=seawall-lookup`, `Group=seawall-lookup`, `UMask=0007`, `RuntimeDirectory=seawall-lookup`, `RuntimeDirectoryMode=0750`, `ExecStart=` with `--socket /run/seawall-lookup/lookup.sock` and no key path, `IPAddressDeny=` with each reserved block, `InaccessiblePaths=` with `/var/lib/seawall` and `/etc/seawall`, and each other sandbox key of "The lookup service". No `seawall-lookupd.socket` exists. `sysusers.conf` has `u seawall-lookup` and `m seawall-gw seawall-lookup`. The gateway unit has `Wants=` and `After=seawall-lookupd.service`, and the gateway's default `--lookup-socket` is the socket of the lookup unit. `docs/install.md`'s build command has no `--features`. Then the daily units, and for part two the gateway's `--probe-key`.

#### 11. `range/domain/`

*   `range/domain/compose.yaml` (Create): the containers and the dual-stack network of "Test range for domain assessment".
*   `range/domain/pins.env` (Create): the `debian:13-slim` and `rust` digests and the snapshot date.
*   `range/domain/images/` (Create): `builder/`, `nsd/`, `tool/`, `stubs/` (for `stub-ct` and `echo`), `sink/`, `capture/`. `web/`. `probe/`. `mail/` and `ssh/`. The nuclei files of the probe image.
*   `range/domain/zones/` (Create): `root.zone`, `range.test.zone`, `range.test-notoken.zone`, `clean.test.zone` and the reverse zones. `bare.test.zone`, `multi.test.zone` and `lookups.test.zone`. `file.test.zone`. Markers such as `@DKIM_RANGE@` that `up.sh` fills.
*   `range/domain/fixtures/` (Create): the stub's crt.sh, Cert Spotter and RDAP answers. The names of `lookups.test` are not a file: `seawall-stub-ct` makes them.
*   `range/domain/config/` (Create): the range's `scope.toml`, `root-hints.txt` and `providers/`, `egress.toml` and `limits.toml`.
*   `range/domain/up.sh`, `down.sh` and `tool-start.sh` (Create): the contract of "The scripts".
*   `range/domain/README.md` (Create): what is planted where.

#### 12. Rust tools of the range and the data

*   `crates/range-stubs/` (Create): `Cargo.toml`, `README.md`, `src/lib.rs`, `src/bin/seawall-stub-ct.rs` (part one) and `src/bin/seawall-stub-echo.rs`, with tests of each switch in `tests/stub_ct_tests.rs` and `tests/stub_echo_tests.rs`. `tests/range_files_tests.rs` parses the root hints and the provider list of the range.
*   `crates/data-tool/` (Create): `Cargo.toml`, `README.md`, `src/lib.rs` with the logic and a thin `src/main.rs`: `seawall-data providers [--offline <dir>] [--out <dir>]`, and `seawall-data nuclei-templates <release folder> [--set <file>]`. `src/sources.rs` has the addresses and one reader for each form, `src/store.rs` the lock and the write, and `src/nuclei_templates.rs` the command `nuclei-templates`. Tests: `tests/providers_tests.rs` on fixtures in `tests/fixtures/` (the same bytes each time, no reserved range, a file in a changed form refused, the old list kept after each failure) and `tests/nuclei_templates_tests.rs` (a filled `sha256`, `sha256_changed`, `missing`, `interactsh`, `helper_file`, another release, the sorted rewrite, and a set that stays as it was after each refusal).
*   `crates/range-test/` (Modify): `Cargo.toml` (the dependencies of "Manifests") and `src/main.rs` (`--suite` and `--lookup-request` in the parser, "The range test"). The domain suite in `src/domain/mod.rs` (the stage list), one module for each stage named after it (`lookup.rs`, `proof.rs`, `discovery.rs`, `probe.rs`, `active_checks.rs`, `nuclei.rs`), the pcap reader and the capture rules in `src/domain/capture.rs`, and the export in `src/domain/export.rs`.
*   `crates/record-trace/src/main.rs` (Modify): the lines of a run of domains (actions `run`, `daily`, `before_run`, `domain_daily`, `discover` and `outside_check`) belong to no plan, so the converter counts and skips them.

#### 13. `docs/`

*   `docs/designs/domain_assessment.md` (Create): this document.
*   `docs/designs/seawall.md` (Modify): the scope file's `[[domain]]` table, the operation and role lists, `[probe]` and the alternative "Checks from outside the network with a probe", which now points here, the stop bullet.
*   `docs/authorisation.md` (Create): the template.
*   `docs/legal-review.md`, `docs/legal-review.md.sig` and `docs/legal-signers` (Create): "The legal sign-off". `crates/domain/tests/legal_review.rs` (Create). `docs/legal-signers` and the test are gate files.
*   `docs/threat-model.md` (Modify): its source sentence names both designs, the lookup service row, the privacy statement and the rows of part one, the signed-approval rows (a compromised gateway can no longer widen the allowlist, and an approver's key is a new row), the probe and the echo rows, nuclei.
*   `docs/agents.md` (Modify): every new command and operation, and what an agent leaves to a person: authorise, confirm, override, port exceptions, resume and installing the allowlist on the probe.
*   `docs/install.md` (Modify): the lookup service's user and units, the daily timer, the probe key and the build of `seawall-probe`.
*   `docs/dependencies.md` (Modify): each new crate with its features, users and license, and nuclei with its templates.
*   `crates/README.md` (Modify): the new crates and the count. `crates/evidence/README.md` (Modify): version 3 and the `sample/v3/` folder. `crates/checks/README.md` (Modify): the outside loader and the template-set loader. `scripts/README.md` (Modify): the domain step of `check-integration.sh`, the steps of `check.sh`, and the version-3 table of `verify_chain.py`. `range/README.md` (Modify): a link to `range/domain/README.md`.

### Command line

Every command follows the base design's output rules: text lines on standard output, errors as `seawall: <text>` on standard error, the last line `fingerprint: <fp>` or `fingerprint: unknown`, and `--json` for one JSON object with `ok`, `error`, `detail`, the command's fields and `fingerprint`. Each text label is the name of its JSON field. Exit 0 when the command did what it asked and every result it prints is `clean` or `clean (excepted)`, 2 for a usage error, and 1 otherwise: a refusal, a `finding`, `check_failed` or `not_checked` result, an `overdue` or stale mark, or an allowlist out of date. `--socket <path>` and `--record <dir>` default as in the base design.

| Command | How | Text output | JSON fields |
| --- | --- | --- | --- |
| `domain add <domain> [--proof dns \| --proof file --host <name>]` | `domain_add` | `label: <name>` and `value: <text>`, or `url: <url>` and `value: <token>` | `domain`, `label`, `url`, `value` |
| `domain prove <domain>` | `domain_prove` | `state: <state>`, `lapsed: yes\|no`, `error: <error>` when it is set, one `server: <name> <address or -> <answer>` line each, `cname: <name>` and the same lines for its servers when there is a target, or `url:`, `status:` and `answer:` for a file | `domain`, `state`, `lapsed`, `error`, `servers`, `cname`, `url`, `status`, `answer` |
| `domain authorise <domain> --document <file> --signed-by <text> --expires <YYYY-MM-DD> --countries <CC,CC> [--probe-address <address>]...` | hashes the file, then `domain_authorise` | `domain:`, `document_sha256:`, `expires:`. A file over 16 MiB is refused with `document_too_large` before the request | `domain`, `document_sha256`, `expires` |
| `domain revoke <domain>` | `domain_revoke` | `revoked: <domain>` | `domain` |
| `domain sign <domain>` | `domain_sign` | `domain:`, `seq:` | `domain`, `seq` |
| `domain submit <folder>` | the operation named by the `action` line of each `.state` file, with its `.sig` file | the output of that operation | the output of that operation |
| `domain daily [--wait]`, `discover <domain> [--wait]`, `assess [<domain>] [--wait]`, `finding retest <target> <check> [--wait]` | the run operation | `run: <id>`, `queued: yes` when queued, and for `assess` `sessions: <n>` and `wait_seconds: <n>`. With `--wait`, it reads the record every 2 seconds until the run's `outcome` line and prints one `<target> <check> <state> [<reason>]` line for each of the run's `check` lines and `outcome: <state>`. `discover --wait` also prints what the search for hosts gave ("What is built") | `run`, `queued`, `sessions`, `wait_seconds`, and with `--wait` `checks` and `outcome`. `discover --wait` also has `result` |
| `domain hosts <domain>` | reads the record | one line a host and address: `<host> <address> <class> <provider or -> <owner or -> <reverse or -> <confirmed: host, range or no>`, with `gone`, `not_current` or `new` when it applies | `hosts` |
| `guidance <target> <check>` | reads the record | the card of "Guidance cards and status" | `card` |
| `domain confirm <domain> (<host>... \| --range <range>)`, `domain unconfirm <domain> (<host>... \| --range <range>)`, `domain override <domain> <host> <address> --reason <text>` | the approval operation | `confirmed: <host> <address>...`, `needs_override: <host> <address>`, and the reminder to reinstall the allowlist | the response's fields |
| `domain except <domain> <host> <port> --reason <text>`, `domain except <domain> <host> <port> --remove` | `domain_except` | `host:`, `port:`, `removed: yes\|no` | `host`, `port`, `removed` |
| `probe key [--etc <dir>] [--keys <dir>] [--gateway-user <name>]` | as root, no socket | `probe_key: <keys>/gw/probe` and `public_key: <keys>/probe.pub`. It refuses with `not_initialised` when `<etc>/installation` or `<keys>/gw/` is missing, with `already_exists` when either file exists, and with `wrong_user` when the gateway user does not own `<keys>/gw/` | `probe_key`, `public_key` |
| `probe allowlist [--out <file>]` | reads the record and the last `hello` in it | the file, then `sha256: <hex>`, then for each domain whose installed section differs the review list of "Reviewing a new file". With `--out`, it writes the file and prints the hash and the review list | `allowlist`, `sha256`, `review` |
| `probe check` | `probe_check` | `state: <state>`, `part: <part>` on a mismatch, and the `hello` values, `port25` included | the response's fields |
| `status` | reads the record and the target names of the scope file | the top of "Guidance cards and status", one `domain: <name> proof <state> [lapsed] authorisation <until\|none\|expired\|revoked> [expires soon]` line each, then the outside pairs with their state, `excepted` results and marks | adds `domains`, `last_runs`, `new_addresses`, `allowlist` and the outside pairs |

`--wait` gives up after the run's `wait_seconds`, which the response and the `intent` line carry: the bound of "Capacity" plus 60 seconds for an active run, and 30 minutes for each domain plus 60 seconds for a passive run. A `discover` has 240 seconds more for the lines of the hosts. It then exits 1 and writes to standard error `seawall: wait_timeout: run <id> has no outcome after <n> seconds` and `detail: the record holds the lines that the run has written so far`. With `--json`, `error` is `wait_timeout` and `detail` holds the second text.

**Signing options.** Every approver command that records a decision (`domain authorise`, `revoke`, `sign`, `confirm`, `unconfirm`, `override` and `except`) takes `--key <file>` (default `~/.config/seawall/approver_ed25519`), `--signer ssh-keygen` and `--export <folder>`, and runs the three steps of "Signed domain decisions": `domain_draft`, the printed change, then the operation with the signature. Before it signs, it prints `seq:`, `added:` and `removed:` lines, one for each line that the new state adds or removes. With `--export` it prints `state: <folder>/<domain>.<seq>.state` and sends nothing more.

**What is built.** `probe key`, `discover` and `domain hosts`. `discover` takes `--record` only with `--wait`. It reads the end of the record before it sends the request, so it starts no run that it cannot follow. With `--wait`, the last line is the fingerprint of the run's `outcome` line, or after `wait_timeout` that of the last line of the run. A run that dropped its domain prints `outcome: completed`, writes the reason of the `refusal` line to standard error and exits 1. With `--json`, `error` holds that reason. `seawall status` does not show the results of a `discover` yet.

Before `outcome:`, `discover --wait` prints `crt.sh: <state> [<reason>] [<limit>], <n> names` and the same line for `certspotter`, without the count when it is `off`. Then come `hosts: <n> found, <n> new, <n> changed, <n> gone, <n> unanswered`, and `truncated: time` after a time cut. With `--json`, `result` is the entry of the domain in the `outcome` line. A run without a whole search prints none of the first three lines. A time cut exits 1 with a text on standard error. A failed source alone does not change the exit code, because the checks are the result of the command.

`domain hosts` prints `-` for a value that is missing, and one line with `-` in each place for a host without an address. The owner is a JSON string, because it comes from a registry and can hold spaces. After the values come the marks `gone` and `wildcard_certificate`. The column of the confirmation and the marks `not_current` and `new` are not built yet. Each entry of `hosts` in the JSON output has `host` and the fields of the last `discovery` line without `new`. When the record has no host of the domain, the command exits 1 with `no_hosts`, so a misspelled name does not look like an empty domain. A `discovery` line that it does not know gives `record_malformed`.

The `status` line of the allowlist is `allowlist: out of date since <time>, decisions not installed: <n>`, and with `--json` the field `allowlist` holds `out_of_date_since` and `not_installed`.

### Verification Plan

*   **Build and unit tests**: a clean `check.sh: PASS <sha>` (AGENTS.md, "Build and test"). A run of everything has every check-library step, then `test-ranges` (clippy and the tests of the hook crates with the feature) and `feature-leak`. The legal test `crates/domain/tests/legal_review.rs` runs in step `test`. So do the tests that run the readers of DNS messages, lookup messages, probe messages, the probe allowlist, signed states, root hints and mail records on generated input ([check_library.md](check_library.md), "Testing").
*   **Probe refusals**: `crates/probe/tests/probe_tests.rs` shows that no connection reaches the test listener for a refused request. The capture cases of the stage `probe` show that no packet leaves.
*   **Domain range**: the checks of both parts as the cases of `seawall-range-test --suite domain`, one stage each, run by `scripts/check-integration.sh` in the `integration` workflow, each stage followed by `scripts/verify_chain.py` and the capture check.
*   **Journeys**: CUJ 1 and CUJ 2 in the stage `proof`. CUJ 3 and CUJ 4 in `discovery`. CUJ 5 in `proof` (lapse) and `discovery` (refused run). CUJ 9 in `probe`. CUJ 6, CUJ 7 and CUJ 8 in `active-checks`.
*   **Record of a full range run**: the release `domain-record-active-checks`, published by the workflow `domain-record` and verified by the command in its `VERIFY.txt` ("Publishing the active-checks record"). It is a record of the range, not of a real network.
*   **Legal sign-off**: the three files and the test of "The legal sign-off" (Q3). The active checks do not ship without them.
