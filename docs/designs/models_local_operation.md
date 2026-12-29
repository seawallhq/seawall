# Models and local operation

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revised after review
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs models and local operation for Seawall. Eight pieces of it are built. Record version 4 is one: the `evidence` crate and `scripts/verify_chain.py` accept its kinds and states ("Record"). The second is in `crates/checks`: the rendering of a draft with its marks, and the conversion of an OSV record ("The draft form and its rendering", "Structured import (OSV)"). No command uses it. The third is the library `crates/model`: the settings file with the modes off and local, the messages between the gateway and the model service, the check of the request fields, the list of open-weight models, the building of a prompt, its filter, the pseudonyms and the reading of an answer ("Configuration", "Wire protocol between the gateway and the model service", "What goes into a prompt", "Model drafts"). The fourth is the model service `seawall-modeld` for the local route, in `crates/modeld`, with the stand-in `seawall-model-stub` for its tests ("Arguments", "Wire protocol between the gateway and the model service", "Test range and CI"). No unit and no install step runs the service yet, and the gateway does not call it yet. The fifth is in the gateway: the operations `draft_add`, `check_approve` and `check_withdraw`, the content store, and the read of the approved files and the taken ids at start ("Gateway operations", "Drafts, the content store and approval"). No command sends these operations, and an approved file does not run yet. The sixth is the check of an audit folder: `seawall evidence verify` with `<record>`, and the library `evidence::audit` behind it ("Audit export"). No command writes such a folder yet. The seventh is the command `seawall model statement`, for the modes off and local ("The egress statement"). The eighth is the reproducible build of `seawall` in `crates/xtask`, with the release name in `seawall --version` ("Reproducible release builds"). The hosted route is not built yet, and every setting of it is refused. The rest of this document is not built yet. It builds on the base design, [seawall.md](seawall.md), and reuses its gateway, record, scope file, roles and approval rules. Each section says what changes in them.

The owner set the scope on 2026-12-18. This design does five things:

1.  **Check files approved by a person.** A new check file runs only after an approver approves its exact bytes. Every such file is `human-only`: it reports a finding and changes nothing on a target. A draft comes from one of three sources: a file that a person writes, an import of a structured security record in the OSV format, or a model that reads an advisory.
2.  **Open-weight models behind one service.** Seawall uses open-weight models only. It reaches them only through the model service `seawall-modeld`, over one wire format: the OpenAI-compatible chat completions request. The model drafts `human-only` check files and nothing else. The design names no fixed model: it picks one for each use from scores read at primary sources, then confirms the pick on Seawall's own evaluation set. The default of this design is `gpt-oss-120b`.
3.  **Two routes.** The local route reaches a runtime on a loopback address of the tool's machine. The hosted route reaches one OpenAI-compatible endpoint over HTTPS: OpenRouter, Nous Portal, a direct inference provider from a built-in list, or a runtime that the operator runs, on a rented GPU or their own machine. Each endpoint kind has privacy settings that Seawall puts in every request or that the operator confirms, and the hosted route has a monthly spend cap. In strict local mode the hosted route does not exist.
4.  **An egress statement.** `seawall model statement` prints what Seawall's own processes can send, to which address, under which settings, and what Seawall does not control.
5.  **An audit export.** `seawall evidence export --audit` writes a folder that an auditor checks with the copied `seawall evidence verify`, a Rust subcommand that needs no installation.

This design imports structured data before it uses a model. Debian and Ubuntu publish their fixes as OSV records: a package, a release and a fixed version, as data. The import needs no model and no extraction from prose. No public benchmark tests the step from a CVE to a package and its fixed version, so this design does not rely on a model to recall it. Model drafting serves the advisories that have no such record, and the model reads the values from the advisory text in its prompt. The import and the approval path work with no model.

Model explanations of findings and model-drafted reversible check files are out of this design. They are listed under "Non-Goals" as the later entry "Explanations and reversible drafts".

## Vocabulary

The base design's vocabulary holds (design, [Vocabulary](seawall.md#vocabulary)). The goals G1 to G5, the range, the approver and the operator are defined there. The rules that this document cites by number are the rules of [AGENTS.md](../../AGENTS.md). This design adds these terms:

*   **Model:** a language model that takes text and returns text. **Open-weight model:** a model whose weights are published under a license that lets the operator run it. Seawall uses only these, on both routes.
*   **Route:** one way to reach a model. `local` reaches a runtime on a loopback address of the tool's machine. `hosted` reaches one HTTPS endpoint elsewhere.
*   **Local runtime:** the program that serves the model on the tool's machine, run by the operator. The runtime is llama.cpp's `llama-server` (owner decision, 2026-12-18).
*   **Endpoint:** the base URL of the hosted route. **Endpoint kind:** `openrouter`, `nous_portal`, `provider` (a direct inference provider) or `own` (a runtime that the operator runs, on a rented GPU or their own machine).
*   **Privacy settings:** for each endpoint kind, the request fields that Seawall puts in every hosted request, and the account settings that the operator confirms in `model.toml`. The model service refuses the hosted route until both hold.
*   **First hop:** the endpoint that Seawall connects to. A privacy setting binds the first hop. A router such as OpenRouter or Nous Portal can pass a request to another provider, whose own terms then apply.
*   **Spend cap:** the most that the hosted route spends in one calendar month (UTC), counted by the model service.
*   **Strict local mode:** `mode = "local"`. The hosted route does not exist, and no prompt or model traffic leaves the machine. The gateway's SSH connections to targets are as in the base design.
*   **Model service:** `seawall-modeld`, the only Seawall process that connects to a route.
*   **Task:** one of a closed list of jobs that the gateway asks the model to do. This design has one, `draft_check`.
*   **Prompt:** the exact bytes of one HTTP request body that the gateway builds and the model service forwards to a route.
*   **Digest:** the SHA-256 value, in lower-case hexadecimal, of a byte string: a prompt, a model output or a check file. A digest names stored content. The record keeps the word "fingerprint" for the SHA-256 of a record line.
*   **Content store:** the folder `/var/lib/seawall/content/`, where the gateway keeps prompts, outputs and drafts, each in a file named by its digest.
*   **Draft:** a check file in the content store that the record names in a `draft` line. A person, an import or the model makes one.
*   **Origin:** where a draft came from: `person`, `osv` or `model`.
*   **Approved check file:** a draft whose digest has an approval line and whose id has no later withdrawal line.
*   **OSV record:** one JSON object in the Open Source Vulnerability format ([schema](https://ossf.github.io/osv-schema/)). Its `affected` entries name a package, an ecosystem such as `Debian:13` or `Ubuntu:24.04:LTS`, and the version that fixes it.
*   **Source package and binary package:** Debian builds one or more binary packages, which `dpkg` installs, from one source package. OSV records and security notices name source packages. The helper's fact `package_version` reads binary packages.
*   **Evaluation set:** the fixture advisories built into Seawall, each with the triples it holds and the map to use. `seawall model evaluate` runs a model on them and writes the result to the record.
*   **Filter:** the check that refuses a prompt when the advisory text holds a key, a scope value or the installation identifier.
*   **Installation identifier:** the random identifier that the base design writes into every record line as `installation`.
*   **Pseudonym:** `target-1`, `target-2` and so on, which replace target names in the typed fields of every hosted prompt.
*   **Canary:** a made-up host name, address or key in a test scope file. A test fails when a canary appears in any prompt.
*   **Egress statement:** the text that `seawall model statement` prints.
*   **Stub:** `seawall-model-stub`, a test program that answers like an OpenAI-compatible endpoint with fixed outputs and fault modes. CI uses it for both routes instead of a model.
*   **Audit export:** the folder that `seawall evidence export --audit` writes.

## The Problem

The base design ships four check files built into the gateway. A new weakness needs a new check file, and today only a developer of Seawall can add one. For an organisation without a security team, most new weaknesses arrive as security notices for a distribution. A Debian Security Advisory names a source package, a release and the version that fixes it. Debian and Ubuntu also publish the same facts as OSV records.

Turning a notice into a check file is clerical work. A wrong check file is harmful, though. A wrong fixed version, or a package name that is not installed under that name, makes a vulnerable target report `clean`.

So this design needs three things:

1.  A way for a person to add a check file, with the same approval rule that the base design uses for plans: an approver approves exact bytes.
2.  A conversion from structured data, which needs no extraction from prose, for the notices that have an OSV record.
3.  A model draft for the notices that have none, kept as a draft until a person approves it. The strongest open-weight models need hardware that a small organisation does not own, so the operator can also reach them through a hosted endpoint.

Using a model brings three risks that the base design did not have:

1.  **A model's output can act.** A drafted check file that runs without review lets a model decide what Seawall checks.
2.  **Hostile input.** An advisory is text from outside. Its author can write instructions to the model into it.
3.  **Data leaves the machine.** A hosted prompt reaches a third party. In November 2026, after a canary study by the security firm Dragos, OpenRouter off-boarded three inference providers, which it did not name, and removed 125 endpoints from zero-data-retention eligibility (OpenRouter, 2026-11-22). Together AI reported that an unauthorized party downloaded prompt samples that it had stored from requests to a MiniMax model, GLM-5.2 and Kimi K2.6 in June and July 2026, through a repository credential that had been exposed (Together AI, 2026-11-21). Phala reported that an attacker was able to read the requests to its DeepSeek V4 Flash 0731 deployment on OpenRouter from 21 October to 1 November 2026 (Phala, 2026-11-23). DeepSeek's privacy policy says that it stores the information it collects, prompts included, on servers in the People's Republic of China. The sources are in "Additional Resources". A privacy setting is a promise of the party that receives it, so it binds only the first hop.

This design keeps all three bounded: every new file is `human-only` and needs an approver, the model only fills a closed list of fields, and a hosted prompt holds only filtered advisory text, carries the endpoint's privacy settings and stays under a spend cap. Strict local mode sends no prompt off the machine.

## Goals

The base design's goals G1 to G5 hold. The goals of this design are numbered L1 to L9, so that they do not clash with the goals of other later designs.

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| L1 Approved bytes only | A check file outside the built-in four runs only after an approver approves its exact bytes. | The gateway runs a file only when its digest has an approval line in the record and its id has no later withdrawal. | An approver who approves without reading defeats it. |
| L2 Advice only | No new check file changes a target. | Every approved file is `human-only`. A draft of class `reversible` is invalid in this design. | A wrong file still reports a wrong state. |
| L3 Structured first | A notice with an OSV record becomes a draft with no model. | `seawall check draft import --osv` converts the record. | Source package names need the operator's map to binary names. |
| L4 One service | Every model call goes from the gateway through the model service to the configured route. The gateway holds no model key and opens no connection to a route. | The model service is the only holder of the keys and the route addresses. Its unit limits its addresses in strict local mode. | Seawall does not control the runtime, the endpoint or other programs on the machine. |
| L5 Recorded calls | Every model call is in the record with the route, the endpoint, the prompt digest, the model and the output digest. | An `intent` line before the call and a `model_call` line after it. The prompt and output are kept under their digests. | The digest proves what was sent and received. It does not prove which weights answered. |
| L6 Stated egress | The operator reads, before any call, what Seawall's processes can send, to where, and under which privacy settings. | `seawall model statement` prints it from the configuration and the unit's settings. | It covers Seawall's processes and the first hop only. |
| L7 Hosted privacy | No hosted call leaves without its endpoint's privacy settings and with only filtered text. | The model service refuses a body without the request fields, and the hosted route until the operator confirms the account settings. Pseudonyms and the filter apply to every hosted prompt. | A provider that breaks its own terms keeps what it receives. |
| L8 Bounded spend | The hosted route spends no more than the operator's monthly cap. | The model service reserves `max_call_usd` before it sends, refuses until a cap is set, and refuses a body whose output-token limit is not the configured `max_output_tokens`. | The cap is Seawall's count. A call whose real cost is above `max_call_usd`, reported or not, makes the bill exceed the count. |
| L9 Tested without a model | CI tests both routes with no model, no secret and no network. | The stub and its fault modes. | The stub tests Seawall's handling, not a model's quality or an endpoint's terms. The model evaluation measures the model. |

**Design size:** as in the base design, one operator and up to 20 targets. At most 16 approved check files besides the built-in files, which add at most 20 reads to each target.

## Non-Goals

*   **Explanations and reversible drafts (later work).** a later design, "Explanations and reversible drafts", keeps model explanations of findings (`seawall explain`) and model-drafted reversible check files. Its design starts from this design's model service, wire protocol and routes, and from the acceptance rate that the model evaluation measures.
*   **No closed-weight model.** Neither route serves a model whose weights are not published.
*   **No full budget engine.** The hosted route has one monthly cap and a reservation per call. The local route has no cap. No price table, no per-task budget, no forecast.
*   **No reversible approved file.** Every approved file is `human-only`, also a person's. A reversible file needs the base design's fix flow, and a model-drafted `allowed` address list can cut access.
*   **No firewall rule.** Seawall does not own the operator's firewall and ships no nftables table. The model service's own unit limits its addresses in strict local mode, and the egress statement says what that covers.
*   **No new fact, step type or health type.** They live in the helper and change only through a reviewed change. A fact that reads a source package's version is later work.
*   **No download by Seawall.** Seawall fetches no OSV record, no model and no runtime. The operator brings the files.
*   **No model call from the check flow or on a timer.** A check result never depends on a model. Every model call starts from a command that a person or the operator's agent runs.
*   **No approval or withdrawal by a model or an agent.** A model has no role on the gateway socket. An agent never runs `check approve` or `check withdraw` ([docs/agents.md](../agents.md)).
*   **No automatic fallback between routes.** A call goes to the route that the command names, or to `default_route`. A failed call is not sent again on the other route.
*   **No training, fine-tuning or retrieval index. No model weights shipped with Seawall.**
*   **No attack agent.** The later design "Attack sandbox and benchmark" adds it ("Future Improvements" notes its candidate models).

## What the tool claims

An approved check file means: these exact bytes were approved by this user at this time, and the record says where the draft came from. It does not mean the check is correct.

A model draft's marks mean: this value appears in the advisory text as a whole token. They say where a value came from. They do not say that it is the right value for that package and release.

A hosted `model_call` line means: Seawall sent these bytes, with these privacy settings, to this endpoint, and received these bytes. It does not mean the endpoint or the provider behind it kept to its terms.

## Open Questions

The owner settled the runtime, the model rule, the hosted route, the audit export format, the place of this document and the list of direct providers on 2026-12-18. They are in "Decisions". No design question remains open.

Questions that need running code or a provider's account are under "Assumptions".

## Critical User Journeys (CUJs)

The journeys of this design are numbered L1 to L10.

### CUJ L1: Import an OSV record and approve it

*   **Given**: An installation with the import. The approver is in both `seawall-approvers` and `seawall-operators`, so that they can read the draft (see "Approval and withdrawal"). The operator has saved the OSV record of a Debian advisory as a file. The record names the source package `libde265` with fixed versions for Debian 13 and Ubuntu 24.04.
*   **When**: The operator runs `seawall check draft import --osv dsa.json --id libde265-dsa --map libde265=libde265-0`, then `seawall check draft show <digest>`. An approver reads the output and runs `seawall check approve <digest>`.
*   **Then**: The import prints the draft's digest and that it is valid. The show command prints the TOML, the origin `osv`, the record's id and digest, and the map. After the approval, `seawall check` runs the file with the built-in files and reports `finding` on the range machines that plant the old version.

### CUJ L2: Add a person's check file

*   **Given**: A check file of class `human-only` that a person wrote, for example a `listening` check of another port.
*   **When**: The operator runs `seawall check draft add <file>`. An approver runs `seawall check approve <digest>`.
*   **Then**: The draft line has origin `person` and the operator's user. An operator who runs `check approve` gets `not_allowed`. A file of class `reversible` is stored as an invalid draft and cannot be approved.

### CUJ L3: Turn on the local model

*   **Given**: The tool's machine has one GPU with 80 GB of memory and runs `llama-server` with the default model on `127.0.0.1:8080`.
*   **When**: The operator writes `/etc/seawall/model.toml` with `mode = "local"`, the URL and the model file's digest, starts `seawall-modeld`, and runs `seawall model statement` and `seawall model test`.
*   **Then**: The statement names the loopback address, says that the model service's unit denies every other address, and says what Seawall does not control. The test sends a fixed advisory and prints the model, the state and both digests. The record holds an `intent` line and a `model_call` line.

### CUJ L4: Draft a check file from an advisory

*   **Given**: A working model service. An advisory with no OSV record, saved as a text file.
*   **When**: The operator runs `seawall check draft new --advisory notice.txt --id curl-notice --map curl=curl`, then `seawall check draft show <digest>`.
*   **Then**: The draft is stored and valid. The show command prints the TOML, the model, the prompt and output digests, and for each package and fixed version whether it appears in the advisory as a whole token. `seawall check` does not run the draft.

### CUJ L5: An advisory that holds a secret

*   **Given**: An advisory file that holds a private key block by mistake.
*   **When**: The operator runs `seawall check draft new --advisory <file> --id x`.
*   **Then**: The gateway refuses with `outbound_refused` and the reason `private_key`. No prompt is built and no call starts. The record holds a `refusal` line with the reason and the advisory's digest, never its text.

### CUJ L6: Withdraw an approved file

*   **Given**: An approved file with id `libde265-dsa`.
*   **When**: An approver runs `seawall check withdraw libde265-dsa`. Later, someone drafts a new file with the same id.
*   **Then**: The next `seawall check` does not run the file. The new draft is refused with `id_taken`: an id is never used for two sets of bytes.

### CUJ L7: Hand evidence to an auditor

*   **Given**: An installation with a record, model calls and approved files, and an anchor file kept off the machine.
*   **When**: The operator runs `seawall evidence export --audit <dir>` and gives the folder and the anchor to an auditor.
*   **Then**: The auditor runs `./seawall evidence verify --anchor <file> --content content --manifest manifest.json record` from the folder. The binary is the operator's own `seawall`, copied into the folder, and needs no gateway, configuration or install. It reports whether the chain holds, whether it ends at the anchor, and whether each content file matches its digest and the line that names it. An auditor on another platform downloads the release build of the tag that `README.txt` names, for Linux amd64, Linux arm64 or macOS, checks it against the published checksums, and runs the same command. The auditor adds nothing to the folder, because a file that the manifest does not list fails the check. The anchor and a downloaded build stay outside it, and the auditor runs that build by its path from inside the folder. An auditor who trusts no download rebuilds the tag and compares the checksum. `python3 verify_chain.py --anchor <file> record` stays as the fallback for the chain and anchor alone.

### CUJ L8: CI without a model

*   **Given**: A pull request from a fork, with no secret.
*   **When**: CI runs `scripts/check.sh`.
*   **Then**: The model tests run against the stub, on both routes. They cover the task, each filter reason, each stub fault mode, the wrong caller, the canary check, the request fields of each endpoint kind, the pseudonyms and the spend cap.

### CUJ L9: Use an open model through OpenRouter

*   **Given**: An installation with the hosted route. An OpenRouter key with the account's privacy setting "ZDR only" chosen, saved as a file.
*   **When**: The operator sets `mode = "hosted-and-local"`, a `[hosted]` table with `kind = "openrouter"`, the model `openai/gpt-oss-120b`, two allowed providers, `confirmed = ["zdr_only_account"]`, a monthly cap of 20 US dollars and a largest call cost of 0.05 US dollars. They run `seawall model statement`, then `seawall check draft new --route hosted --advisory notice.txt --id curl-notice --map curl=curl`.
*   **Then**: The statement names the endpoint, the model, the two providers, the request fields `provider.only`, `zdr`, `data_collection` and `allow_fallbacks`, the confirmed account setting, the cap and the largest call cost, and says that the settings bind only the first hop. The draft is stored as in CUJ L4. The `model_call` line names the route, the endpoint, the providers, the call's cost and the month's spend so far.

### CUJ L10: The cap and strict local mode

*   **Given**: The hosted route of CUJ L9, with a month's spend that leaves less than one call's largest cost under the cap.
*   **When**: The operator runs `seawall check draft new --route hosted ...`. Later, they set `mode = "local"`, remove the `[hosted]` table, and run it again.
*   **Then**: The first call is refused with `spend_cap_reached` before any connection, and the `model_call` line has state `refused`. The local route still works. After the change, `--route hosted` is refused with `route_off` and a `refusal` line, and the local route works. A `[hosted]` table left in a `local` file makes the whole file invalid, and then every call is refused with `config_invalid`.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Scope | Open-weight models only, local and hosted. Every new check file is `human-only`. Audit export kept. Explanations and reversible drafts later | Owner, 2026-12-18 |
| Order of sources | Person and OSV import first, model drafts after | Owner, 2026-12-18 |
| Service | One service, `seawall-modeld`, under its own user, holds every key and route address | This design |
| Wire format | One OpenAI-compatible chat completions adapter for both routes. The endpoint URL is configuration | Owner, 2026-12-18 |
| Hosted endpoints | Kinds `openrouter`, `nous_portal`, `provider` and `own`, each with its required privacy settings | Owner, 2026-12-18 |
| Hosted privacy | Request fields in every hosted body, account settings confirmed by the operator, the filter and pseudonyms on every hosted prompt | Owner, 2026-12-18 |
| Hosted spend | One monthly cap on the hosted route, enforced by the model service. The hosted route is refused until it is set | Owner, 2026-12-18 |
| Direct providers | Kind `provider` accepts only an entry of the built-in list `crates/model/providers.toml`, each with its URL, request fields, account settings and terms link, checked by a test. The DeepSeek direct API is not on it | Owner, 2026-12-18 |
| Strict local mode | `mode = "local"` refuses the hosted route | Owner, 2026-12-18 |
| Prompt bytes | The gateway filters the advisory, then builds and digests the prompt before the `intent` line. The model service checks the request fields and forwards the bytes unchanged | This design |
| Local runtime | llama.cpp `llama-server`, run by the operator | Owner, 2026-12-18 |
| Model | Chosen for each use from primary-source scores, then confirmed on Seawall's evaluation set. Default `gpt-oss-120b`. Smaller models measured as a lower-quality option | Owner, 2026-12-18. See "Choosing the model" |
| Audit export format | The record, the content files named by digest and a manifest, checked by the Rust subcommand `seawall evidence verify`. The existing `verify_chain.py` stays in the export for a chain-only check with Python | Owner, 2026-12-18 (the verifier language changed with the Rust rule of the same day) |
| Place of this document | `docs/designs/`, with a change to the first paragraph of `AGENTS.md` | Owner, 2026-12-18 |
| Model output | JSON that a schema built into Seawall constrains: a list of package, distribution and fixed version. The gateway renders the TOML | This design |
| Approval of check files | Approver role, by digest, written to the record as an `approval` line | The base design's approval rule |
| Stored content | One content store named by digest. The record is the index and the only source of the approved set | This design |
| Record format | Version 4. The check library writes version 2 and domain assessment version 3 | Owner, 2026-12-18 |
| Release builds | Reproducible release builds of `seawall` for Linux amd64, Linux arm64, macOS arm64 and, when its two builds match, macOS amd64, with published checksums, so an auditor on any of them runs `seawall evidence verify`  | Owner, 2026-12-18 |
| Language | Every new component, test program and tool of this design is Rust. The one Python file it touches, `scripts/verify_chain.py`, exists already and stays for compatibility | Owner, 2026-12-18 |
| Egress limit | Systemd's per-unit address settings on `seawall-modeld.service` in strict local mode. No firewall table | Owner, 2026-12-18 |
| Default | Models off. A missing `model.toml` means off | This design |

### Processes on the tool's machine

The base design's diagram gains one service:

```text
 operator ── seawall (command line)
                 │ /run/seawall/gateway.sock   (group decides operator or approver)
                 ▼
        seawall-gatewayd   (user seawall-gw)
        scope file, read key, record, content store,
        prompt template, prompt filter, pseudonyms
           │                                    │
           │ SSH to targets                     │ /run/seawall-model/model.sock
           ▼                                    ▼   (only seawall-gw is served)
        targets                         seawall-modeld   (user seawall-model)
                                        model.toml, keys, spend count
                                          │ HTTP, loopback          │ HTTPS
                                          ▼                         ▼
                                   llama-server              hosted endpoint
                                   (127.0.0.1)               (off in strict local mode)
```

*   **The gateway** stays the only writer of the record and of the content store. It filters each advisory, builds every prompt with the pseudonym map and the request fields, stores it, writes the `intent` line, asks the model service, stores the output, writes the `model_call` line, renders and validates drafts, and applies the approval rules. It opens no connection to a route and holds no model key.
*   **The model service** reads `model.toml` and the keys, checks the model file's digest, checks the request fields and the spend cap, and forwards one prompt at a time for each route. It has no access to the record, the scope file, the SSH keys or the gateway socket. It keeps one file on disk, the month's spend.
*   **The command line** gains the commands in "Commands". It reaches the model service only through the gateway. The read-only commands read the record and the content store themselves, as `seawall status` does.
*   **Roles.** The groups stay `seawall-operators` and `seawall-approvers`. The gateway gives the model service's user (`--model-user`, default `seawall-model`) no role, also when an administrator adds it to a group by mistake, so every request from it is `no_role`.

### Commands

| Command | Reaches | Role |
| --- | --- | --- |
| `seawall check draft add <file>` | Gateway `draft_add` | Operator or approver |
| `seawall check draft import --osv <file> --id <id> [--map ...]` | Converts locally, then gateway `draft_add` | Operator or approver |
| `seawall check draft list` | Record folder | Read access to the record |
| `seawall check draft show <digest>` | Record folder and content store | Read access to both: an operator, or an approver who is also in `seawall-operators` |
| `seawall check approve <digest>` | Gateway `check_approve` | Approver |
| `seawall check withdraw <id>` | Gateway `check_withdraw` | Approver |
| `seawall check` (changed) | Gateway `check` | Operator or approver |
| `seawall model statement` | `model.toml` and `systemctl show` | Any user |
| `seawall model test [--route <r>]` | Gateway `model_test` | Operator or approver |
| `seawall check draft new --advisory <file> --id <id> [--map ...] [--route <r>]` | Gateway `draft_new` | Operator or approver |
| `seawall model evaluate [--runs <n>] [--route <r>]` | Gateway `model_evaluate` | Operator or approver |
| `seawall evidence export --audit <dir>` | Record folder, content store, `model.toml` | Read access to the record and the content store |
| `seawall evidence verify [--anchor <file>] [--content <dir> --manifest <file>] <record>` | The files it names | Any user |

The output, JSON, exit, timeout and size contract of each command is in the implementation plan, under `crates/cli/`.

### Gateway operations

Each new operation follows the base design's message rules ([docs/agents.md](../agents.md), "The gateway socket"): one JSON object per line, at most 64 KiB, at least one record line per request, and `fingerprint` in every response after a written line. Each record line carries the base design's `caller` object and the request, as every gateway line does. The requests of a user without a role are the exception: the gateway keeps no request of them and counts most of them ([seawall.md](seawall.md#processes-on-the-tools-machine), "Messages"). A line on a stop place that is not a `stop` is another: the gateway closes the connection and writes no record line. The gateway checks the base design's refusals first, in their order, then the refusals listed here, in the order given.

| Operation | Request fields | Role | Refusals, in order | Record lines | Response fields |
| --- | --- | --- | --- | --- | --- |
| `draft_add` | `text` (string, the TOML), `source` (null, or `{"kind":"osv","sha256":<hex>,"osv_id":<string>,"map":{<source>:[<binary>]}}`) | Both | `malformed_request`, `input_too_large`, `input_not_text`, `id_taken`, `content_failed` | One `draft` line | `digest`, `id`, `valid`, `reason`, `origin`, `approved`, `repaired` |
| `draft_new` | `id`, `advisory` (string), `map` (object, can be empty), `route` (`"local"`, `"hosted"` or null for `default_route`) | Both | `malformed_request`, `bad_id`, `input_too_large`, `input_not_text`, `id_taken`, `outbound_refused`, `config_invalid`, `model_off`, `route_off`, `model_service_unreachable`, `busy`, `input_too_large` (the built prompt) | `intent`, `model_call`, then `draft` when the call answered with a package | `digest`, `id`, `valid`, `reason`, `model_call` |
| `model_test` | `route` | Both | `malformed_request`, `config_invalid`, `model_off`, `route_off`, `model_service_unreachable`, `busy` | `intent`, `model_call` | `model_call`, `packages`, `expected` |
| `check_approve` | `digest` | Approver | `malformed_request`, `draft_unknown`, `draft_invalid`, `id_taken`, `too_many_checks`, `too_many_reads` | One `approval` line | `id`, `digest` |
| `check_withdraw` | `id` | Approver | `malformed_request`, `not_approved` | One `withdrawal` line | `id`, `digest` |
| `model_evaluate` | `runs` (1 to 10, default 10), `route` | Both | `malformed_request`, `config_invalid`, `model_off`, `route_off`, `model_service_unreachable`, `busy` | For each run of each fixture an `intent` and a `model_call` line, then one `evaluation` line | `fixtures`, `meets_default_bar`, `meets_option_bar` |

A refusal in this table writes one `refusal` line, as in the base design. A model call that has started (its `intent` line is written) and is then refused or fails writes only its `model_call` line, with state `refused` or `failed` (see "Model drafts"). The operations `check_approve` and `check_withdraw` join `APPROVER_ONLY`. The list of operations grows by 6. The three operations on drafts are built, and `draft_new`, `model_test` and `model_evaluate` are not built yet. `stop` refuses none of the three operations on drafts, because they reach no target.

**One model operation for each route at a time.** The gateway keeps one lock for each route in `crates/gateway/src/model_flow.rs`. `model_test` and `draft_new` hold it for their one call, and `model_evaluate` holds it for the whole evaluation, so no other call can take the route between its runs. An operation that finds the lock held refuses with `busy` before its `intent` line. `model_evaluate` reads `status` once, at its start, and uses that `config_sha256` for every run. A run that is refused or fails counts as not accepted, and the evaluation goes on with the next run.

The `model_call` object of a response holds `state`, `reason`, `route`, `endpoint`, `model`, `model_file`, `cost_microusd`, `prompt_sha256`, `output_sha256` and `elapsed_ms`. The `packages` of `model_test` are the triples that the model returned, and `expected` says whether they equal the answer of the built-in test advisory.

### The model service

#### Configuration

The model service reads `/etc/seawall/model.toml` at start and at each request, as the gateway reads the scope file. The file is owned by root with mode 0644 and holds no secret. A missing file means models are off.

`crates/model/src/config.rs` reads the file. The file is a regular file of at most 64 KiB of UTF-8 TOML. It is opened without blocking, so a FIFO at the path is refused and does not hold a request. A file that exists and cannot be read, is not a regular file, is not TOML or breaks a rule below is invalid (`config_invalid`), and never means off. An unknown key makes the file invalid too, at the top and in a table. The error names the key, such as `local.url`, and never repeats the value. The error of a file that cannot be read or is not TOML has no key, and gives at most the line number.

*   `mode`: `"off"`, `"local"` (strict local mode) or `"hosted-and-local"`. Default `"off"`. `"hosted-and-local"` is not built yet: today it makes the file invalid, and the error says that the hosted route is not built yet.
*   `default_route`: `"local"` or `"hosted"`. Required in `hosted-and-local` mode, and `"local"` only when a `[local]` table exists. In `local` mode it is absent or `"local"`, and the default route is `local` either way. In `off` mode it is also absent or `"local"`, and there is no default route. Today `"hosted"` is refused in every mode. Any other value makes the file invalid (`config_invalid`).
*   Every route's URL is a base that ends in `/v1`. The service sends to `<url>/chat/completions`, on both routes.
*   `[local]`: required in `local` mode, optional in `hosted-and-local` mode. Optional in `off` mode too, where its rules still hold, so that `mode = "off"` alone turns models off and the table can stay.
    *   `url`: an `http` URL whose host is an IPv4 or IPv6 loopback address literal and whose path ends in `/v1`, such as `http://127.0.0.1:8080/v1`. A host name, `https`, another address or another path ending makes the file invalid (`config_invalid`). The scheme is in lower case, and an IPv6 address is in square brackets. The port is optional, from 1 to 65535. Each path segment is 1 or more of `A-Z`, `a-z`, `0-9`, `.`, `_`, `~` and `-`, and is not `.` or `..`. So the URL has no user name, query, fragment, percent sign or trailing slash. It has at most 256 bytes.
    *   `model`: the name that the runtime serves, 1 to 256 bytes with no control character. The built-in list of open-weight models does not apply here.
    *   `model_sha256`: the digest of the model file, 64 lower-case hex digits.
    *   `model_path` (optional): the absolute path of the file to check against `model_sha256`, with no control character. It must be readable by `seawall-model` and outside the home folders, which the unit hides.
    *   `api_key_file` (optional): the absolute path of a file that holds the runtime key, with no control character. The key is sent as `Authorization: Bearer <key>`. Owned by root, group `seawall-model`, mode 0640. The service reads the file at each request in `local` mode. It is a regular file of at most 4096 bytes with 1 or more visible ASCII characters, and at most one line end (LF or CRLF) after them. A file that breaks this rule or cannot be read gives `config_invalid` with the `detail` `local.api_key_file`, for `status` and `call`, so no call goes out without its key.
    *   `timeout_seconds`: 1 to 900, default 600. `max_output_tokens`: 1 to 16384, default 4096.
*   `[hosted]`: not built yet. Today the table makes the file invalid in every mode, and the error says so. Required in `hosted-and-local` mode. In `local` mode, a `[hosted]` table makes the file invalid.
    *   `kind`: `"openrouter"`, `"nous_portal"`, `"provider"` or `"own"`.
    *   `url`: required for kind `own`, and an `https` URL whose path ends in `/v1`. For the other kinds Seawall has the URL built in, and a `url` key makes the file invalid: `https://openrouter.ai/api/v1` for `openrouter`, `https://inference-api.nousresearch.com/v1` for `nous_portal`, and the URL of the list entry for `provider` (see "The list of direct providers").
    *   `model`: an id from the built-in list of open-weight models (`crates/model/src/open_models.rs`), spelled as OpenRouter spells it, such as `openai/gpt-oss-120b`. Nous Portal accepts the same ids. A runtime of kind `own` serves the model under that id. An id that is not on the list makes the file invalid. The list grows only through a reviewed change.
    *   `providers`: for `openrouter`, 1 to 8 provider names, which go into `provider.only`. For `provider`, exactly one name from the list of direct providers. Absent for the other kinds.
    *   `confirmed`: the account settings that the operator has set and confirms, as the table below requires.
    *   `key_file`: the endpoint key, sent as `Authorization: Bearer <key>`. Owned by root, group `seawall-model`, mode 0640.
    *   `monthly_cap_usd` and `max_call_usd`: the spend cap and the most that one call can cost, in US dollars, each above 0. No default.
    *   `timeout_seconds`: 1 to 900, default 120. `max_output_tokens`: 1 to 16384, default 4096.

The privacy settings of each endpoint kind:

| Kind | Request fields that the gateway puts in every body | Account settings in `confirmed` | The first hop's promise covers |
| --- | --- | --- | --- |
| `openrouter` | `"provider":{"only":[<providers>],"zdr":true,"data_collection":"deny","allow_fallbacks":false}` | `zdr_only_account`: "ZDR only" chosen in the account's privacy settings | OpenRouter's routing to the named providers. Each provider's own retention is its terms |
| `nous_portal` | none | `privacy_mode`: Privacy Mode on for the key's account | Nous's own storage. Nous keeps operational metadata and can route to third-party services, whose terms then apply |
| `provider` | The entry's `request_fields` in the list of direct providers | The entry's `confirmed` settings | That provider, under the terms that the entry links |
| `own` | none | none | The operator's runtime. On a rented machine, the hosting company's terms also apply. Seawall cannot check who runs the endpoint |

The Nous Portal facts come from secondary sources (assumption A11). The hosted route's build reads Nous's privacy page and updates this table before release.

Every body on both routes also carries `"max_tokens":<max_output_tokens>` of the route, which the model service checks (check 9 below), so one call cannot ask for more output than the configuration allows.

#### The list of direct providers

Kind `provider` accepts only a provider on a list built into Seawall, `crates/model/providers.toml` (owner decision, 2026-12-18). `crates/model/src/providers.rs` embeds it with `include_str!` and parses it with `toml`. One entry per provider:

```toml
# Together AI is not on this list. Add it only when its updated terms show
# that it no longer stores samples of zero-retention traffic.
[[provider]]
name = "fireworks"                                    # the name in model.toml, matching ^[a-z0-9-]{1,32}$
url = "https://api.fireworks.ai/inference/v1"         # https, path ends in /v1
request_fields = {}                                   # JSON fields that the gateway puts in every body
confirmed = []                                        # account settings the operator confirms
terms_url = "https://fireworks.ai/product/inference"  # the terms that promise zero retention
read_on = "2026-12-18"                                # the day a person read those terms
```

`crates/model/tests/providers_tests.rs` checks the list: it parses, names are unique and match the pattern, each `url` and `terms_url` is `https`, each `url` path ends in `/v1`, each `confirmed` value and each `request_fields` key is on a closed list in `providers.rs`, each `read_on` is a date, and no `url` host is `deepseek.com` or ends in `.deepseek.com`. The DeepSeek direct API is not on the list, because DeepSeek's privacy policy says it stores the prompts it collects on servers in the People's Republic of China.

The list starts with the providers whose zero-retention terms the hosted route's build reads and confirms on its day. The only starting candidate is Fireworks AI (zero retention by default for serverless open models, so `confirmed = []`), and it stays only if that build confirms its terms. Together AI is not on the starting list (owner, 2026-12-18): it stored samples of customer prompts, and those samples leaked. It can be added later only if its updated terms show that it no longer stores samples of zero-retention traffic. The list file's first comment says the same. A candidate whose terms the build cannot confirm is left out. While the list is empty, kind `provider` makes the file invalid. Modal sells GPUs that run the operator's own runtime, so it is kind `own`, not a list entry. A new entry needs a reviewed change that names the terms read.

The digest of the file's bytes is `config_sha256`. When `local.model_path` is set, the service hashes the file at start and again when `model_path`, `model_sha256`, or the file's device, inode, size or change time differ from the last check. It compares them at each `status` and at each `call` that gets as far as the `busy` check, and hashes in one background thread. While it hashes, a local call is refused with `busy`. A digest that differs refuses every local call with `model_digest_mismatch`. So does a read error in the middle of the hash, until the file or its settings change or the service restarts. A file that does not open or is not a regular file gives the same reason at once. That result is not stored, so the next request tries again. Two writes of the same size within one tick of the file system's clock can leave the same change time, so a result for a file that changed a moment ago can miss the second one. For this reason, the service keeps no result for a file whose change time is less than 2 seconds old when it opens the file. It starts no check then, a local call is refused with `busy`, and the next request looks again. A change time in the future counts as old, because only a clock that was set back gives one. The service does not check the mode of the file, so the operator gives write access only to root or the owner of the file. When `model_path` is not set, `model_file` is `not_checked`, and the record says so. A hosted call has `model_file` `remote`.

#### The spend cap

The model service keeps the month's hosted spend in `/var/lib/seawall-model/spend.json`, owned by `seawall-model`, mode 0600, as `{"month":"2026-12","spent_microusd":<integer>}`: the month in UTC, such as `2026-12`, and the spend in micro-dollars. It writes the file to a temporary file, syncs it and renames it. A new month starts from zero. The gateway cannot change the file, so a compromised gateway cannot reset the count.

*   Before a hosted call, the service refuses with `spend_cap_reached` when the month's spend plus `max_call_usd` is above `monthly_cap_usd`. Otherwise it adds `max_call_usd` to the spend and writes the file before it connects.
*   After the call, when the reply reports its cost (`usage.cost`, as OpenRouter does), the service replaces the reservation with that cost, in micro-dollars rounded up to the next whole micro-dollar. Otherwise the reservation stands. A call that fails or times out keeps its reservation, since the endpoint can bill it.
*   A missing `monthly_cap_usd` or `max_call_usd` refuses every hosted call with `no_spend_cap`. An unreadable spend file refuses with `spend_unreadable`. A missing spend file counts as zero spend.
*   A call whose real cost is above `max_call_usd` makes the bill exceed Seawall's count, whether the reply reports the cost or not. The reported cost still goes into the count, so the next calls see it.

The operator also sets a spend limit at the endpoint's account. Seawall's cap counts what Seawall sends. The endpoint's limit covers the key.

#### Arguments

`seawall-modeld --socket <path> --config <file> [--gateway-user <name>] [--spend <file>]`. The defaults are `seawall-gw` and `/var/lib/seawall-model/spend.json`. The service looks the user up at start and fails to start when it does not exist. A settings file that is invalid does not stop the start. The service prints the error, and each request gets `config_invalid`. A socket at the path that refuses connections is stale, and the service replaces it. One that accepts, or does not answer within 5 seconds, is in use and stops the start. No lock joins these steps: when two services start at the same moment over one stale socket, one can remove the socket of the other, and then no caller reaches that other service. The unit runs one service, so this needs a second start by hand in that moment. No check of the caller is lost, and the gateway has the same steps, so the case is accepted.

`--spend` and the feature `test-endpoints` come with the hosted route and are not built yet. A build with the Cargo feature `test-endpoints` also takes `--endpoint-override <url>`, which replaces the URL of every hosted kind and accepts only an `http` URL on a loopback address literal whose path ends in `/v1`, so that CI can send every kind to the stub. The feature is off by default (`default = []` in `crates/modeld/Cargo.toml`). The install steps of `docs/install.md` build with no `--features`, and the shipped unit has no `--endpoint-override`.

#### Wire protocol between the gateway and the model service

The socket is `/run/seawall-model/model.sock`, mode 0666, so that the gateway's user can connect. The service reads the peer's user id from the socket, with `peer_uid` of `crates/model/src/wire.rs`, a copy of the base design's function. The gateway drops its own copy when the gateway starts to depend on `model`. A peer whose user id is not the user id of `--gateway-user` gets `{"ok":false,"error":"not_gateway","detail":null}` and the connection closes before the service reads anything.

*   **Framing.** A request is a header line of at most 4096 bytes: one JSON object and a line feed. The line feed counts. A `call` request is followed by exactly `body_bytes` raw bytes. A response is a header line, followed by exactly `body_bytes` raw bytes when the header has that field. Raw bytes need no escaping, so the digest of the prompt is the digest of the bytes that reach the route.
*   **Strict headers.** Every key is required, and an unknown or doubled key is refused. A value that is not there is null, never an absent key. The gateway checks each value of a response by the rules of "Configuration": the digests, the local URL, the model name and both limits. It also refuses an HTTP status outside 100 to 599 and a `body_bytes` over 262144. A `detail` has at most 256 characters.
*   **Cut messages.** A header or a body that ends early is `malformed_request`. A connection that closes before its first byte gets no answer. A side refuses to write a header, a body or a `detail` over its limit, and then writes nothing. The same holds for a `call` with an empty body or a `config_sha256` that is not a digest, and for an HTTP status outside 100 to 599.
*   **Early refusals.** The service can refuse a `call` from its header and close the connection before the body arrives. The gateway's write then fails with `BrokenPipe` or `ConnectionReset`, and the gateway still reads the response. Only when that read gives no response is it a socket error.
*   **Time limits.** The service sets them, because `crates/model/src/wire.rs` reads and writes with no time limit of its own. Each limit is a deadline for the whole message, because a socket timeout covers one read or one write. The system can also apply the timeout to each part of a large write again, so the service writes at most 16 KiB at once. The header and the body must arrive within 60 seconds of the connect. After the service has its response ready, it closes a connection that does not read it within 60 seconds. A connection that misses its deadline closes with no answer. The time of the call to the route is not part of these limits. The service serves at most 4 connections of the gateway at once and closes any more before it reads. Another user's connection takes none of the 4, and its refusal has a write limit of 1 second.
*   **One call at a time for each route.** A `call` while another call on the same route runs is refused at once with `busy`. It does not wait. The route is free again when the call to the route ends, before the response is written. A gateway that closes its connection during a call does not end the call.

Requests:

```json
{"op":"status"}
{"op":"call","route":"local","config_sha256":"<hex>","body_bytes":<n>}
```

Responses:

```json
{"ok":true,"mode":"hosted-and-local","default_route":"local","config_sha256":"<hex>","local":{"url":"http://127.0.0.1:8080/v1","model":"gpt-oss-120b","model_sha256":"<hex>","model_file":"matched","max_output_tokens":4096,"timeout_seconds":600,"busy":false},"hosted":{"kind":"openrouter","url":"https://openrouter.ai/api/v1","model":"openai/gpt-oss-120b","providers":["<name>","<name>"],"confirmed":["zdr_only_account"],"request_fields":{"provider":{...}},"monthly_cap_usd":20.0,"max_call_usd":0.05,"month":"2026-12","spent_microusd":1250000,"endpoint_override":false,"max_output_tokens":4096,"timeout_seconds":120,"busy":false}}
{"ok":true,"mode":"off","config_sha256":"<hex or null>"}
{"ok":true,"http_status":200,"elapsed_ms":41230,"body_bytes":<m>,"truncated":false,"model_file":"matched","cost_microusd":0,"cost_source":"none"}
{"ok":false,"error":"<reason>","detail":"<text or null>"}
```

The first line is the form with the hosted route, which is not built yet. Today a `status` response in `local` mode is this line, and `crates/model` refuses another `hosted` value than null:

```json
{"ok":true,"mode":"local","default_route":"local","config_sha256":"<hex>","local":{"url":"http://127.0.0.1:8080/v1","model":"gpt-oss-120b","model_sha256":"<hex>","model_file":"matched","max_output_tokens":4096,"timeout_seconds":600,"busy":false},"hosted":null}
```

In a `status` response, a route that is not configured is null. The `model_file` of the local route is `matched`, `not_checked`, or null while no check result holds, because the check runs, waits for a file that changed in the last 2 seconds, or failed. When `model.toml` is unreadable or invalid, `status` returns `{"ok":false,"error":"config_invalid","detail":<the key>}`, with a null `detail` when the error has no key. `cost_source` is `none` on the local route, with `cost_microusd` 0, and `reported` or `reserved` on the hosted route.

The service checks a `call` in this order and refuses with the first reason that holds:

1.  `line_too_long`: the header is over 4096 bytes.
2.  `malformed_request`: the header is not a JSON object, or `op` is missing or is not text.
3.  `unknown_operation`: `op` is not `status` or `call`. Then `malformed_request` for the other keys: one is missing, unknown or doubled, `route` is not `local` or `hosted`, `config_sha256` is not 64 lower-case hex digits, or `body_bytes` is not an integer from 1.
4.  `config_invalid`: `model.toml` is unreadable or invalid. `detail` names the key.
5.  `model_off`: `mode = "off"` or the file is missing.
6.  `route_off`: the route is not configured, or it is `hosted` in strict local mode.
7.  `config_changed`: `config_sha256` differs from the digest of the file as read now.
8.  `body_too_large`: `body_bytes` is over 65536.
9.  `request_fields_invalid`: the body is not UTF-8 or not one JSON object, one of the keys named here is there twice, its `model` is not the route's model, its `max_tokens` is not the integer `max_output_tokens` of the route, it has the key `max_completion_tokens`, `n_predict`, `n_cmpl` or `n` with any value, or, on the hosted route, it lacks the kind's request fields with exactly the configured values. Then, hosted only: `no_spend_cap`, then `privacy_not_confirmed` (`confirmed` lacks a setting that the kind requires). `llama-server` reads `max_completion_tokens` and `n_predict` as other names of the output limit, and `n_cmpl` and `n` as a number of answers, so each one changes the output limit past the check. Every other key passes.
10. `busy`: another call on the route runs, the service is hashing the model file, or the file changed less than 2 seconds ago.
11. Local only: `model_digest_mismatch`.
12. Hosted only: `spend_unreadable`, then `spend_cap_reached`.

The reasons that only the hosted route gives, `no_spend_cap`, `privacy_not_confirmed`, `spend_unreadable` and `spend_cap_reached`, are not built yet, and `crates/model` refuses them as unknown.

Then the service sends `POST <url>/chat/completions` with `Content-Type: application/json`, the route's key when set, and the body. The hosted route uses TLS with the system's root certificates. The service uses no proxy, so an `http_proxy` variable cannot send the call elsewhere. It follows no redirect, because a redirect can send the prompt to an address that the settings do not name: a 3xx reply comes back as it is. It sends a call once. It returns the route's status and body. A body over 262144 bytes (256 KiB) is cut there and `truncated` is true. Failures after the connect starts:

*   `unreachable`: the name did not resolve, or the connect or the TLS handshake failed within 5 seconds (10 for the hosted route). Every other I/O error before the head of the reply counts here, unless it is one of the errors of `bad_response`.
*   `timeout`: no whole response within `timeout_seconds`. With a `timeout_seconds` below 5, a connect that hangs is `timeout` too.
*   `bad_response`: the reply is not HTTP, its status is outside 100 to 599, its head is over 64 KiB, the reply does not show where its body ends, or the runtime closed the connection before a whole reply. A reply shows its end by a `Content-Length`, by chunks (not in HTTP/1.0) or by a status that never has a body (1xx, 204 or 304). Without any of these, the end of the connection is the end of the body, and a cut reply looks whole. So the service refuses it before it reads the body, also when it is complete. An operator whose runtime or proxy ends a body only by closing the connection gets this reason for every call, and must make it send one of the two headers. `llama-server` sends one with every body. After the head of the reply, every error but a timeout counts here, such as a malformed chunk.

The `detail` of these three is null.

A non-2xx status is not a failure of the service: it returns `ok` true with the status and the first 4 KiB of the body, and the gateway maps it. An HTTP 429 is not sent again.

The gateway sends `status`, then `call` on a second connection. It waits 10 seconds for a `status` response and 960 seconds for a `call` response, which covers the largest `timeout_seconds` plus a minute. So one model call takes at most 970 seconds of the gateway's time.

### Choosing the model

**The runtime.** llama.cpp's `llama-server` (MIT). It runs on CPUs and on GPUs, publishes Linux builds, and turns the JSON schema in `response_format` into a grammar that constrains the output. Ollama wraps llama.cpp and adds a daemon, a model registry and an online service that this design keeps off. vLLM serves the same wire format. Seawall uses one wire format, the chat completions request with a JSON schema, so other runtimes can work but are not tested.

**The rule.** The design names no fixed model. For each use, it takes the open-weight models whose license allows the operator's use, reads their scores at primary sources only (a paper, the model card, a government evaluator or the benchmark's maintainer), and picks the strongest for that use. Aggregator sites are leads, never scores. Then Seawall's own evaluation set decides. A reliability audit of eight security benchmarks (arXiv 2609.08765) found that single pipeline choices move published scores by more than 80 points and that 9 of 10 models change rank by 3 or more places when the pipeline is fixed. A published lead of a few points is inside that noise. The most stable signal in that audit is general capability, where the larger model wins.

**The use of this design.** `draft_check` reads a package, a release and a fixed version out of an advisory in the prompt. No public benchmark tests this, or the step from a CVE to a package and its fixed version. So the structured import comes first, the model reads values from the text rather than recalls them, and the evaluation set measures the reading.

**The default: `gpt-oss-120b`** (Apache-2.0, 117B parameters, 5.1B active). Among the open models in one table of one pipeline (Cisco's report, arXiv 2601.21051, Tables 2 and 3), it has the highest scores on the broad knowledge tasks: MMLU-Security 0.880, CyberMetric-2000 0.926, SecBench 0.853 and SecEval 0.904. Its MXFP4 weights are about 65 GB. **Hardware requirement of the default:** on the local route, the tool's machine has one GPU with 80 GB of memory, as the model card states. Without that GPU, the operator reaches the same model on the hosted route: through OpenRouter or Nous Portal, from a direct provider, or on a runtime that they run themselves on a rented GPU or a Mac with 96 to 128 GB of unified memory (kind `own`). The evaluation set measures the model on the route that the operator uses, since an endpoint can serve another quantization.

**The smaller tier: a lower-quality option.** For machines with 8 to 16 GB of memory and no hosted route, the model evaluation measures three 8B models beside the default:

*   `MiST-8B` (Apache-2.0). Its card reports the highest 13-task mean of the 8B models in its table (61.7).
*   `RedSage-Qwen3-8B-Ins` (Apache-2.0). Its paper (arXiv 2601.22159, Table 5) reports a mean of 81.30 over six tasks in its own pipeline.
*   `Foundation-Sec-8B-Reasoning`. Its report has the highest CTI-RCM of the open models in Cisco's table (0.753). **License note:** the Llama 3.1 Community License, plus Apache-2.0 for Cisco's changes. Commercial use is allowed under the Llama 3.1 terms.

Their scores come from different pipelines and are not comparable with each other. `docs/model.md` lists a small model only when it meets the option bar ("Verification Plan": at least 8 of 10 runs accepted for each fixture, and no wrong version marked `in_input`), and labels it as lower quality than the default. The goal of this design is the default, not the smallest model that runs.

**Re-evaluation.** When an open model appears whose primary-source scores beat the default's in one table of one pipeline, the maintainer runs `seawall model evaluate --runs 10` with that model configured. The default's own bar is measured on the local route. A hosted evaluation counts for the hosted route only. The gateway writes one `evaluation` line to the record with the route, the endpoint, the counts and the model file's digest. The candidate becomes the default only when it meets the default bar ("Verification Plan": at least 9 of 10 runs accepted for each fixture, and no wrong version marked `in_input`) and accepts at least as many runs as the current default. `docs/model.md` names the `evaluation` line's fingerprint of each decision. An operator runs the same command to check a model on their own installation.

**Hermes models.** Nous Portal serves Nous Research's Hermes models. Their published scores do not lead on security tasks, so they are not default candidates. The operator reaches the default model through Nous Portal instead.

### What goes into a prompt

The prompt is a chat completions request built by `crates/model` from these fields only:

*   `model` and `max_output_tokens` of the route, from the service's `status` response. The body carries them as `model` and `max_tokens`.
*   For the hosted route, the request fields of the endpoint kind, from the same response (not built yet).
*   The built-in template `draft_check`, with its digest `template_sha256`.
*   The JSON schema of the task, built in.
*   The advisory text that the operator supplied, after the filter.

`chat::build` takes these as the named fields of `Inputs`: `model`, `max_output_tokens`, `pseudonyms` and `advisory`. The template and the schema are built in, so a caller cannot pass others. The type of `advisory` is `filter::Filtered`. Only the filter gives one, for a text that passes, and the crate itself for the advisory of `model test`. That advisory is fixed text and skips the filter, so a target with the name `debian` does not refuse the model test. The body has the keys `model`, `max_tokens`, `messages` (the template as `system`, the advisory as `user`) and `response_format`, in this order and with no white space, so the same inputs always give the same bytes. The pseudonym map of `pseudonym.rs` (target name to pseudonym) applies to typed target fields only. `draft_check` has no target field, so the map changes nothing in its prompt. Nothing else from the record, the scope file, the keys or the configuration can enter a prompt, because the builder takes no other input. The canary test checks this on both routes: CI fills a test scope file with canary host names, addresses and keys and fails when any of them appears in a prompt.

**Pseudonyms.** On every hosted call, the gateway gives the builder a map from each target name to `target-1`, `target-2` and so on, in scope file order, and the builder replaces each target name in a typed field. On the local route the map is empty, and a target field holds the name itself. On the hosted route, a name that the map does not have gives no value, so a real name never goes out by mistake. The task of this design has no target field, so no hosted prompt of this design holds a target name. The rule lives in the builder, with its tests, so that the later tasks that add target fields inherit it. The record keeps the real names: only the prompt has the pseudonym.

**The filter** runs on the advisory text on both routes, before the gateway builds the prompt. It refuses the whole request, and never edits the text, when it finds one of these. The first one in this order is the reason:

*   A private key of a known form (`private_key`), anywhere in a line. The filter checks the form and decodes nothing. These are the known forms, and a private key in another form is not found:
    *   PEM, OpenSSH and SSH2: a `BEGIN` line whose label holds `PRIVATE KEY`. This line refuses alone, also when the rest of the key is cut off. A certificate and a public key block pass.
    *   PuTTY: `PuTTY-User-Key-File-` with a version number and a colon. This line refuses alone too.
    *   DNSSEC: `Private-key-format:`, then `v` and a digit, the first line of a private key file. The case counts, and white space can stand before the `v`. This line refuses alone too.
    *   age: `AGE-SECRET-KEY-1`, `AGE-SECRET-KEY-PQ-1`, or `AGE-PLUGIN-` with the name of a plugin and `-1`, followed by at least 20 Bech32 characters. A whole identity has more, but a key that is cut off must not pass. The case does not count: `age` refuses an identity in lower case, but upper case gives the key back.
    *   WireGuard and DNSSEC: the option name `PrivateKey`, `private-key` or `private_key` in any case, and a whole key. NetworkManager and OpenWrt write the names with `-` and `_`. A `=`, a `:` or a quotation mark (`'` or `"`) stands between the name and the key, also more than one of them, and white space or a line break can stand around each. So `option private_key '<key>'` of OpenWrt and `"privateKey": "<key>"` refuse. White space alone is not enough, because a path can stand after the name, as in `wg set`. A whole key is exactly 43 base64 characters (WireGuard, ED25519, ECDSA P-256), 64 (ECDSA P-384) or 76 (ED448). The `=` at the end of a key is padding and holds nothing of it, so a key without it refuses too.

    A text that only names a form passes, such as a sentence about the option `PrivateKey` with no value.
*   A value of the scope file as a whole token (`scope_value`): a target name, a host name or an address of a target, a public key, a domain or an address range of a domain.
*   The installation identifier, anywhere and in any case (`installation_id`).
*   A string of the form of a common provider key (`key_like`): `sk-ant-`, `sk-or-` or `sk-` followed by at least 20 key characters, or `AKIA` followed by at least 16 upper-case letters or digits. A key character is an ASCII letter, a digit, `_` or `-`. A bare `sk-` counts only with no letter or digit right before it, because `task-`, `risk-` and `disk-` with a long tail are normal words of an advisory. The other prefixes count anywhere, because a key that is joined to a letter must not pass.

A value is a whole token when no letter or digit is right before or after it. The case of ASCII letters does not count. So the target name `web` refuses `Web`, `web.` and `web-server`, and passes `webserver`. A letter or digit that ends an escape right before the value does not count as part of a word: `\n`, `\r` or `\t` written as two characters, `\uXXXX`, `\xXX`, `%XX`, and `=XX` of quoted-printable text. The same holds for the letter that ends a color code or another control sequence of a terminal, such as `[31m`. The filter finds the code by its `[`, its numbers and its letter, so the escape character before it can have any written form, such as `\x1b`, `\033` or `^[`, or be left out. The `[` and the `;` can be written as an escape too. These rules also hold before a bare `sk-`. This rule differs from the one of the marks ("Model drafts"), where a `.`, `:` or `-` after a value ends the token only at the end of a sentence or a clause. So the marks find `web` at the end of a sentence and do not find it in `web-server`.

The filter looks for these forms of a scope value:

*   For a public key, the base64 part, which is the first field that starts with `AAAA`, so another comment does not hide the key. A value with no such field counts whole.
*   For an address, the form of the scope file and the canonical form.
*   For a host name, the name without its trailing dot.
*   For a domain, its name, also inside a name below it such as `www.example.org`.

The filter does not look for a port, a profile name or a DKIM selector, because these are common words or numbers that name no machine. An empty value is skipped, because every text holds it.

The refusal writes a `refusal` line with `outbound_refused`, the filter's reason and the digest of the advisory, never the matching text. On the hosted route the filter keeps these values off a third party. On the local route the prompt is kept in the content store and goes into the audit export, so a key in it spreads to every copy. The filter limits mistakes. It does not stop an insider who pastes a secret in another form. It also passes these:

*   A bare `sk-` key joined to a letter or digit before it.
*   A value that a line break of quoted-printable text splits.
*   An address inside a range of the scope file.
*   An IPv6 address in a form that is neither the one of the scope file nor the canonical one.
*   An IPv6 range in another form than the one of the scope file. With the range `2a01:04f8:0:0::/48` in the scope file, the text `2a01:4f8::/48` passes.
*   A value or a bare `sk-` key right after an escape that the filter does not know, such as the octal `\012`.
*   A WireGuard or DNSSEC key without its option name, because it is base64 like many other values.
*   Such a key after its name with white space only between the two, or with the `=`, the `:` or the quotation mark written as an escape.
*   Such a key that is cut off or broken over two lines, so that no run of 43, 64 or 76 characters is left after the name.
*   An RSA or HMAC key of a DNSSEC file without the first line of the file, because its lines have other names, such as `PrivateExponent:` and `Key:`.
*   A WireGuard `PresharedKey`.
*   An age identity that is cut to fewer than 20 characters after its last `1`.

The filter also refuses some harmless texts. `sk-or-` and `sk-ant-` count inside a word, so a slug such as `disk-or-partition-table-corruption` gives `key_like`. Such a text is rare, and the refusal sends nothing. The operator can take the slug out of the advisory. A text that quotes the line `Private-key-format: v1.3`, or a sample key in its full form, gives `private_key`.

### Drafts, the content store and approval

#### The content store

The gateway writes each prompt, output and draft to `/var/lib/seawall/content/<digest>`: a temporary file in the same folder, a sync, then a rename. A file that already exists with that name is kept when its bytes match the name. Otherwise the new file replaces it, because a damaged file makes its draft `draft_unknown` for ever. A draft that cannot be stored is refused with `content_failed`, and no `draft` line names it. A failed write removes its temporary file, `<digest>.new`, and the start of the gateway removes those that a stopped gateway left. Three cases leave a complete file that no line names: the sync of the folder fails after the rename, the record write fails, or the gateway stops between the rename and the record line. The gateway creates the folder when it is missing and can be created, and it starts without the folder. The folder is owned by `seawall-gw`, group `seawall-operators`, mode 0750, and the files are 0640, so members of `seawall-operators` can read them for `draft show` and the export. The record is the index: a file that no line names is ignored.

#### Three sources of a draft

1.  **A person** (`draft_add` with `source` null): the command line sends the file's text.
2.  **An OSV import** (`draft_add` with `source` set): the command line converts the record and sends the rendered text with the record's digest, its id and the map. The gateway records `source` as the caller states it, since the operator can add any file as a person anyway. The draft's origin is `osv`. The first origin of a digest stays: a later `draft_add` of the same bytes with another `source` does not change it, and the answer gives the origin that counts.
3.  **The model** (`draft_new`): the gateway asks the model for a list of triples and renders the text itself. The origin is `model`.

#### Validation

The gateway stores every draft, valid or not, and validates it with `Library::parse_area`, the same parser as the built-in area files. A draft is also invalid when its class is `reversible` (reason "class: only human-only files can be approved in this design"). A draft that has `refs` or `refs_reason` is invalid too, because no test compares a mark in a draft with the mappings. So is a draft that has `problem`, `problem_one`, `means` or `why` (reason "problem: a draft cannot have problem, problem_one, means or why"), because nobody reviewed its words and a reader takes an explanation as Seawall's own. The `draft` line records the result. Its `reason` names the key and the position of the error, and never quotes the draft, which can hold a secret. The answer has the full message. When the same bytes are added again, the latest `draft` line gives the validity, so a draft that an older parser refused can become valid.

A text over 24 KiB is refused with `input_too_large`. A text with a control character other than tab, line feed and carriage return is refused with `input_not_text`. A client sends raw UTF-8 and escapes only what JSON requires. Then the JSON form of the text is at most twice its size, and the request fits in the gateway's 64 KiB line when `source` takes at most 15 KiB. A client that writes other characters as `\u` escapes can go over 64 KiB, and gets `line_too_long`.

As a convenience, `draft_add` and `draft_new` refuse an id that is already taken (`id_taken`) before they store anything or call the model. `check_approve` checks again. `draft_add` accepts the exact bytes of a file that is approved now, writes a missing or damaged content file again and leaves the approval as it is. The answer says so with `approved` and `repaired`. Other bytes with that id, and the bytes of a withdrawn file, stay `id_taken`. A draft that is not one check with a valid id has the id null. It can never be approved, so `id_taken` does not apply to it.

#### The draft form and its rendering

Both the import and the model give a list of triples: package, distribution and fixed version. `crates/checks/src/draft.rs` renders them with an id into the text of an area file `packages` with one `human-only` check, which has one read of the fact `package_version` for each package:

*   The map turns each source package into the binary packages that the operator names. A package with no map entry keeps its name.
*   Packages in name order. The check lists the distributions in name order. The first gives `finding_when`, and each other one has its own entry in `finding_when_by_distribution`, also when its version is the same, so the approver sees every version.
*   A package name is the `argument` of its read, in double quotes.
*   The title, the exposure, the profiles and `retest` are those of the built-in check `package-below-fixed`. The advice names the fixed versions when all packages share them, and otherwise points to the versions of the check.
*   No comment line. The provenance is in the record, not in the bytes.

The rendering checks each triple after the map: the package matches `^[a-z0-9][a-z0-9+.-]{1,63}$`, the distribution is one of `debian 12`, `debian 13`, `ubuntu 22.04`, `ubuntu 24.04` and `ubuntu 26.04`, and the fixed version is a Debian version of at most 64 characters that sorts above `0`. The area format has no limit on the length of a version, so only this check holds it. At or below `0`, the check is never a finding. The same triple twice counts once. These cases refuse the draft with a reason:

*   A triple that fails its check, or a map entry that names no binary package.
*   Two triples with the same package and distribution and different versions, also when the versions sort equal.
*   A package with no version for a distribution that another package has. A check compares every package on every distribution that it lists, so a comparison with the version of another distribution can give a false `clean`. The operator imports such packages one at a time through the map.
*   More than 8 packages, the most reads that a check can have. A model draft can name more, and is refused then.

Rendering is a pure function. The test parses a rendering, renders the parsed file again and compares the bytes, and it checks that the parse gives an equal `Check`.

#### Approval and withdrawal

`check_approve <digest>` checks, in this order, against the approved set at that moment:

1.  `draft_unknown`: no `draft` line names the digest, or the content file is missing or does not match its digest.
2.  `draft_invalid`: the `draft` line says invalid, or the file does not parse now.
3.  `id_taken`: the id is the id of a built-in file, or any earlier `approval` line names it, withdrawn or not, also when another field of that line cannot be read. An id never names two sets of bytes, so `check` lines and history keep one meaning for each id.
4.  `too_many_checks`: with this file, the approved set holds more than 16 files.
5.  `too_many_reads`: with this file, the approved files add more than 20 reads to a target. A read is a pair of fact and argument, counted once, and a pair that a built-in file already reads adds none. The gateway counts the reads from the content files at that moment. An approved file that it cannot read then adds none, and it can become readable later, so the approved files can come to add more than 20 reads. The check of a target holds the limit of 20 itself, over the files that it reads.

Then it writes the `approval` line with action `check_approve`, the digest, the id, the class and the origin. The approver names the digest, so they approve the bytes that `draft show` printed. `draft show` ends with a warning that a package that is not installed under the named name reads `not-installed`, which is `clean` (see `crates/cli/`).

**An approver who approves drafts is also in `seawall-operators`.** The content store and the record are readable by that group only, and the base design lets an approver be in `seawall-approvers` alone. Membership of `seawall-operators` grants reads of these files and the operator's gateway operations, and no new operation. `docs/install.md` states this setup rule.

`check_withdraw <id>` refuses `not_approved` when the id is not in the approved set. Otherwise it writes a `withdrawal` line with the id and the digest. The id stays taken.

**One lock for each decision.** The gateway holds one lock from the first check of `draft_add`, `check_approve` or `check_withdraw` to the change of its state, after the record line is written. So two approvals at once cannot take one id or pass a limit together. A failed write leaves no line in the record and changes no state. The state is read from the record again only after a panic with the lock held. While another record is at the path, such as an empty folder, each of the three operations answers `record_failed` until the right folder is back or the gateway restarts ([seawall.md](seawall.md), "Record", "One record").

### Structured import (OSV)

`crates/checks/src/osv.rs` converts one OSV record, which the operator saved from a distribution's or osv.dev's published data. The command line reads the file, at most 1 MiB, and converts it locally:

*   A record that is not of a known form stops the import with `osv_invalid`: a text over 1 MiB, JSON nested over 127 levels or with a repeated key, a `schema_version` whose major version is not 1, a `withdrawn` record (a `withdrawn` of null counts as absent), and a key that the converter reads with a wrong type. The limits are 2,000 `affected` entries, 100 ranges and 10,000 `versions` in an entry, 100 events in a range, and 1 to 200 printable ASCII characters for the id, an ecosystem and a package name. Other keys are ignored, because a minor version of the schema can add keys. No message quotes a value of the record that failed its check.
*   Every entry needs a `package` with `ecosystem` and `name`. The schema also allows an entry without it, for Git details. The converter refuses the record then. No Debian or Ubuntu record that we sampled has one.
*   It reads each `affected` entry whose `package.ecosystem` is `Debian:<n>` (distribution `debian <n>`) or `Ubuntu:<yy.mm>` with or without `:LTS` (distribution `ubuntu <yy.mm>`), when the distribution is one that a draft can name and has a row in the releases of `crates/advisories`. Today these are Debian 12 and 13 and Ubuntu 22.04, 24.04 and 26.04. It lists every other entry as `other_ecosystem` and skips it, also each `Ubuntu:Pro:` entry, whose fix needs an Ubuntu Pro subscription.
*   In each range of type `ECOSYSTEM`, an event `{"fixed": <version>}` gives the fixed version. The version `0` means "never affected" and is no fix.
*   OSV calls a version affected when any entry, range or `versions` list of the package says so. So the converter judges all entries of one mapped package and distribution together. When none has a fix, each is listed as `unfixed` and skipped. When one has a fix, the pair gives a triple only if the record calls every version below the fix affected, and no version at or above it. A version of such a pair that is not a Debian version is `osv_invalid`. A `GIT` range names commits and changes nothing. Each of these stops the import with `osv_ambiguous`:
    *   Two different fixed versions, also when one of them is `0`.
    *   An entry with no fix.
    *   An `ECOSYSTEM` range with no `fixed` event, or with a `last_affected` event.
    *   An `ECOSYSTEM` range with no `introduced` event of `0`, or with a `limit` event. A check has no lower bound, so a version before the range gives a false finding.
    *   An `introduced` or listed version at or above the fix.
    *   A range of type `SEMVER`, whose versions are not compared.
*   OSV names source packages. Each `--map <source>=<binary>[,<binary>...]` names the binary packages to check. A source package with no map is listed as `no_map`, or as `unfixed` when it has no fix, and skipped, because a name that is not installed reads `not-installed`, which is `clean`. `--map libde265=libde265` is the way to say that the names are equal.
*   A fixed version is a version of the source package, and the check compares it with the version of the binary package. Most binary packages have the version of their source, but some have their own (A5). Such a package cannot be checked this way: with a higher version of its own, such as `dmsetup` from `lvm2`, it reads `clean` on a vulnerable target. The converter sees no installed version, so it cannot find such a package. The import prints a warning, and the operator leaves the package out of the map.
*   No triple left stops the import with `osv_no_fixed`, which keeps the skipped entries.
*   Every `osv_invalid` check of the record comes before the first `osv_ambiguous` check, and `osv_no_fixed` comes last, so the reason does not depend on the order of the entries.

The skipped entries are printed. The rendered text goes to the gateway as `draft_add` with `source`.

### Model drafts

`draft_new` runs these steps:

1.  Check the request, the size and the text, and refuse a taken id.
2.  Run the filter on the advisory.
3.  Ask the model service for `status`, and pick the route: the request's `route`, else `default_route`. A `status` of `config_invalid` gives `config_invalid`, `mode` off gives `model_off`, a route that `status` shows as null gives `route_off`, and a socket error or no answer within 10 seconds gives `model_service_unreachable`. A route that a running `model_evaluate` holds gives `busy`.
4.  Build the prompt for that route, with the hosted request fields and the pseudonym map when the route is `hosted`, and compute `prompt_bytes` and `prompt_sha256`. A prompt over 65536 bytes gives `input_too_large`. Store the prompt and the advisory.
5.  Write and flush the `intent` line with action `model_call`. When the write fails, no call starts.
6.  Send `call` with the route and the `config_sha256` from step 3.
7.  Store the output under its digest, and write the `model_call` line with the state and reason of the next step.
8.  Parse the output: `choices[0].message.content` must be one JSON object that follows the schema (`bad_output` when it does not). The reply's `usage` token counts and `model` go into the line when present, with the cost that the model service returns. They stay when the content is `bad_output`.
9.  Render and validate the draft, store it, compute the marks and write the `draft` line. An empty list gives no draft and no `draft` line: the operation ends with `no_supported_package`.

The schema asks for `{"packages":[{"package":<string>,"distribution":<one of the five>,"fixed_version":<string>}]}` with at most 45 items and no other key. It uses `enum` and `maxItems`, and no length keyword or pattern for a string. The rendering of the draft enforces the lengths. The template states the form too, because the runtime does not show the schema to the model. No free-text field comes back, so an injected advisory cannot speak to the approver through the draft.

An empty list is a valid answer. Without it, the model has to invent an entry for an advisory with no fix for the five distributions. The rendering refuses an empty list with a reason of its own, that the advisory names no supported package, so it never becomes a draft.

The limit of 45 items is 9 packages on 5 distributions, one package more than a draft can hold. The runtime ends a longer list at the limit, and the cut list looks complete. So a list with 45 items or more is `too_many_packages`, whatever it names. A shorter list with more than 8 packages is refused by the rendering.

`chat::parse` reads the reply. The content is strict: a code fence, text around the object, an extra, missing or doubled key, an array in place of an object or a distribution outside the list is `bad_output`. The reply around the content can have other keys. Each of its values stands for itself: a count or a model name that is missing, doubled or of another type is left out and changes no other value. The package names and the versions are untrusted until the rendering checks them.

**Marks.** For each triple, the package name and the fixed version each get a mark: `in_input` when the value appears in the advisory text as a whole token, else `not_in_input`. The token characters are letters, digits, `.`, `+`, `~`, `:` and `-`. None of them stands right before the value. After the value, a letter, a digit, `+` or `~` continues the token, and a `.`, `:` or `-` continues it unless a blank or the end of the text follows. Closing quotes, closing brackets and commas can stand between the two. So `1.2.3-1` inside `1.2.3-1+deb13u1` is `not_in_input`, and `1.2.3-1.` at the end of a sentence is `in_input`. A wildcard or a placeholder goes on with the value: `1.2` in `1.2.*` and `linux-image` in `linux-image-<abi>` are `not_in_input`. The marks go into the `draft` line, and `draft show` prints them. A mark says where a value came from. An advisory's author controls what the text holds, so a mark is not a proof that the value is right.

**Which line a refusal writes.** A reason found before the `intent` line (steps 1 to 4) writes one `refusal` line, as in the base design. A reason found after it writes only the `model_call` line, with the state that the table below gives. `model_test` and `model_evaluate` follow the same rule.

The model service holds no record lock. The gateway holds the writer's lock only while it appends one line, never while a model call runs.

| Model service result | Gateway reason | `model_call` state |
| --- | --- | --- |
| `config_invalid`, `model_off`, `route_off`, `config_changed`, `body_too_large`, `no_spend_cap`, `privacy_not_confirmed`, `request_fields_invalid`, `busy`, `model_digest_mismatch`, `spend_unreadable`, `spend_cap_reached` | The same | `refused` |
| `unreachable`, `timeout`, `bad_response` | The same | `failed` |
| Socket error or no response within 960 seconds | `model_service_unreachable` | `failed` |
| HTTP status other than 2xx | `http_error`, with the status in `outputs.http_status` | `failed` |
| `truncated` true | `too_large` | `failed` |
| Content not JSON, or not of the schema apart from the number of items | `bad_output` | `failed` |
| A list of 45 items or more | `too_many_packages` | `failed` |
| An empty list, for `draft_new` | `no_supported_package` | `answered` |
| An `intent` with no `model_call` at start | `interrupted` | `failed` |
| Any other answer that parses | null | `answered` |

### Loading approved files in a check

At start, the gateway reads the record once with `evidence::read_chain` (`crates/gateway/src/startup.rs`). The pass builds the approved set, the set of taken ids, and the list of `intent` lines with action `model_call` and no `model_call` line of the same `corr`. For each of those, it writes a `model_call` line with state `failed` and reason `interrupted`. It keeps the sets current as it writes lines. When the base design's fix flow has its own start-up read (`recover.rs`), both use this one pass.

At each `check` request:

*   The built-in checks run first in check-id order, then the approved files in id order.
*   For each approved id, the gateway reads `content/<digest>`, checks its digest and parses it. A missing file, a digest that differs and a file that does not parse skip that file, with `check_file_missing`, `check_digest_mismatch` or `check_file_invalid`. The request writes one `refusal` line that lists the skipped files, and the response lists them in a new array `skipped` of `{"check":<id>,"reason":<reason>}`. The other files run.
*   On each target, the gateway reads each pair of fact and argument once and passes the value to every check that needs it.

**Bounds.** Approved files raise no size limit and no time limit. Their reads go into the one batch of the target, which ends at the target's deadline. Their results come in the pages of `status`, and the loader holds an approved file to the reads that a built-in check can have. [check_library.md](check_library.md), "Changes to the gateway's check flow", gives the rule in its item "Results in pages".

### The egress statement

`seawall model statement` prints, from `model.toml` and the unit's settings, what Seawall's own processes can send. It reads no record and writes no record line. Each `model_call` line holds `config_sha256`, which the statement prints too, so a reader can match a call to the configuration it ran under.

It prints:

*   The path of the settings file, and whether there is a file. A missing file is mode `off` and exit 0, so without this line a mistyped `--config` gives the claim of mode `off` with no sign of the mistake. The text has the path in quotation marks with its control characters escaped, so a path adds no line to the statement
*   The mode and the default route
*   for the local route: the URL, the model, the model file's digest, whether the service checks the file (`local.model_path`), the file of the runtime key (`local.api_key_file`), which the service sends to the runtime, and both limits. The command opens neither file. In `off` mode it prints no local route, also when the `[local]` table stays in the file, because nothing can use it
*   for the hosted route (not built yet): the endpoint kind and URL, the model, the allowed providers, the request fields that every body carries, the account settings that the operator confirmed, the monthly cap and the largest cost of one call. It does not print the month's spend, which only the model service can read. Each hosted `model_call` line holds it as `month_spent_microusd`
*   The load state, the user and the state of `seawall-modeld.service`, and its `IPAddressDeny=` and `IPAddressAllow=` values, sorted, read with `systemctl show` in every mode. The load state is there because `systemctl show` also exits 0 for a unit that is not installed, with empty values. An empty user is printed as `root`, as systemd runs such a unit. With the hosted route, also its `ExecStart=` (not built yet)
*   what a prompt holds (the model name, the output limit, the template, the schema and the filtered advisory text) and what Seawall itself never puts in (the scope file, the keys, the record, target names). The next line states the limit of the filter: an advisory with a key or a scope value in a form that the filter does not know passes ("What goes into a prompt")
*   every connection to another machine, and every name lookup, that Seawall's programs on the tool's machine make: SSH to the targets, the TCP connections of the health checks of a fix, the lookup of a target's host name, the DNS queries of `seawall-lookupd` and its HTTPS requests to a certificate search service, to a second one with `--certspotter`, and to the address registries, and the downloads of `seawall-fetch` with their lookups. The list is a fixed text without addresses, because the command reads neither the scope file nor the gateway's configuration. It leaves out `seawall-data`, which runs from a checkout only, and the programs of the system that Seawall starts or asks
*   The claims, chosen by these rules:
    *   `mode = "off"`: "Seawall makes no model call."
    *   `mode = "local"`, and the unit is loaded, denies `0.0.0.0/0` and `::/0`, and allows only ranges inside `127.0.0.0/8` and `::1/128`: "Seawall's model service sends prompts only to a loopback address on this machine. Its configuration allows no other address, and its unit denies every other address."
    *   `mode = "local"`, and the unit settings were not read or differ: the same first sentence, then "Its configuration allows no other address. Its unit's address settings were not read or allow more."
    *   `mode = "hosted-and-local"` (not built yet): "Seawall's model service sends prompts to <url>, and to the loopback address of the local route when one is set. The privacy settings above bind <the first hop's name> only. Seawall cannot check what <the first hop> or the providers behind it keep." Then the "covers" text of the kind from the table of "Configuration".
    *   When the unit's `ExecStart=` holds `--endpoint-override` (not built yet): "This is a test build. The endpoint URL is replaced."
    *   Always last: "Seawall does not control what the runtime or endpoint, or any other program on this machine, sends."
*   `config_sha256`

**What the unit's lists do not show.** The statement reports the settings of the unit, not that the kernel applies them. systemd also applies the lists of the slices above a unit, and an allowed address there wins over a denied one. The statement does not read those. Where the kernel or the container manager has no eBPF support for control groups, systemd still prints the lists, and they deny nothing. `docs/model.md` names both cases. The refusal of a non-loopback URL in the model service depends on neither.

**Which file the statement describes.** The command reads `/etc/seawall/model.toml` or its own `--config`. The model service takes its file from its own argument `--config`, and the command does not compare the two. When a unit or a drop-in starts the service with another file, the statement describes a file that the service does not use. So the operator gives `--config` the path in the `ExecStart=` line of the unit, as `docs/model.md` says.

**Why the unit settings.** `IPAddressDeny=any` and `IPAddressAllow=localhost` in `seawall-modeld.service` make systemd drop the service's packets to any address but loopback. They belong to Seawall's own unit and change nothing for other programs. A firewall table is a rule on the operator's firewall, which Seawall does not own. The model service also refuses a non-loopback local URL in its own code, so the limit holds where systemd cannot apply the setting. For the hosted route, the operator installs the drop-in `/etc/systemd/system/seawall-modeld.service.d/hosted.conf`, which empties `IPAddressDeny=`, and the statement then reports that the unit allows every address.

### Record

The base design's line format, chain and write order hold ([Record](seawall.md#record)). The check library writes version 2 and brings the rule that a reader accepts every version up to its own. Domain assessment writes version 3. This design writes version 4.

#### Versions

*   Every line that this design's gateway writes has `"v":4`. Lines with `v` 1 to 3 stay as they are, and a record holds all four.
*   Each kind and state has the version that brought it. A line whose kind or state is newer than its `v` is malformed.
*   A line's `v` is never lower than the `v` of the line before it, so every line after the upgrade carries the new version.
*   An older reader refuses a line with `v` 4 by its version, with the reason "v is 4, not from 1 to 3", not with a chain error. That is the signal to upgrade it.
*   **Downgrade is not supported.** An older gateway refuses to start once the last line has `v` 4, because `Writer::open` parses the last line. To turn this design off, set `mode = "off"` and withdraw the approved files.

#### New and changed kinds

| Kind | Since | Written when | States |
| --- | --- | --- | --- |
| `intent` | 1 | Also before each model call, with action `model_call` | none |
| `model_call` | 4 | After a model call ends, or the model service refused it | `answered` (new, 4), `failed` (from 1), `refused` (new, 4) |
| `draft` | 4 | A draft was stored | none. `outputs.valid` holds the result |
| `approval` | 1 | Also when an approver approves a check file, with action `check_approve` | none |
| `withdrawal` | 4 | An approver withdrew an approved check file | none |
| `evaluation` | 4 | `model_evaluate` ended | none |
| `refusal` | 1 | Also for the new reasons | none |

Line contents, in `inputs` besides `caller` and `request`, and in `outputs`:

*   `intent` (action `model_call`): `task`, `route`, `prompt_sha256`, `prompt_bytes`, `template_sha256`, `input_sha256` (the advisory: the operator's for `draft_new`, the built-in fixture's for `model_test` and `model_evaluate`, stored in the content store in every case), `config_sha256`.
*   `model_call` (action `model_test`, `draft_new` or `model_evaluate`): inputs as the `intent` line, plus `url`, `model`, `model_sha256` and `model_file` (`matched`, `not_checked` or `remote`). A hosted line adds `kind`, `providers`, `request_fields` and `confirmed`. Outputs `output_sha256`, `output_bytes`, `http_status`, `elapsed_ms`, `input_tokens`, `output_tokens`, `model_reported`, `cost_microusd`, `cost_source`, `month_spent_microusd` and `reason`.
*   `draft` (action `draft_add` or `draft_new`): inputs `id`, `origin`, `source` and, for a model draft, `model_call`, the fingerprint of the `model_call` line. `origin` and `source` are those of this request. Outputs `digest`, `valid`, `reason` (the key and the position, without text of the draft), `packages` (the triples after the map) and `marks`.
*   `approval` (action `check_approve`): inputs `digest`. Outputs `id`, `class`, `origin` (of the first `draft` line of the digest).
*   `withdrawal` (action `check_withdraw`): inputs `id`. Outputs `digest`.
*   `evaluation` (action `model_evaluate`): inputs `runs`, `route`, `url`, `eval_set_sha256` (see `crates/model/src/eval.rs`), `config_sha256`, `model`, `model_sha256`, `model_file`. Outputs `meets_default_bar`, `meets_option_bar` and `fixtures`, an object that maps each fixture name to its counts `accepted`, `failed` and `wrong_in_input`. A run is accepted when its triples after the map equal the fixture's answer. A run whose call fails or is refused counts as not accepted.

A `model_call` line, for example:

```text example
{"v":4,"installation":"...","seq":412,"time":"...","corr":"...","kind":"model_call","component":"gateway","target":null,"action":"draft_new","inputs":{"caller":{...},"config_sha256":"...","input_sha256":"...","model":"gpt-oss-120b","model_file":"matched","model_sha256":"...","prompt_bytes":5834,"prompt_sha256":"...","request":{...},"route":"local","task":"draft_check","template_sha256":"...","url":"http://127.0.0.1:8080/v1"},"outputs":{"cost_microusd":0,"cost_source":"none","elapsed_ms":41230,"http_status":200,"input_tokens":1611,"model_reported":"gpt-oss-120b","month_spent_microusd":null,"output_bytes":912,"output_sha256":"...","output_tokens":240,"reason":null},"state":"answered","prev":"..."}
```

The `request` of a `draft_new` or `draft_add` line keeps the request without its `advisory` or `text`, which the content store holds under `input_sha256` or `digest`. A refusal line leaves the text out too, and then nothing holds it, because a refused text can hold a secret. The gateway leaves `text` out whatever `op` is, because a misspelled `op` can come with a draft. A line that is too long or is not a JSON object leaves only its length and its SHA-256 (base design, "Messages"). The stored content is not part of the chain. The chain holds the digests, so an edit of a stored file shows against the line that names it.

**Content fields.** These fields, and only these, name a file of the content store: `intent.inputs.prompt_sha256`, `intent.inputs.input_sha256`, `model_call.outputs.output_sha256` when not null, `draft.outputs.digest` and `approval.inputs.digest`. The other digests of a line (`template_sha256`, `config_sha256`, `model_sha256`, `eval_set_sha256`, `source.sha256`) name things that are not stored. An `intent` line counts only with the action `model_call`, and an `approval` line only with `check_approve`, because the lines of a fix have the same kinds. The list is in [docs/evidence-schema.md](../evidence-schema.md), "Content fields", and `evidence::audit::content_fields` gives the fields of a line to the verifier and the audit export. The content files stay for the life of the installation (assumption A4).

### Audit export

`seawall evidence export --audit <dir>` extends the base design's `evidence export`. It writes a new folder (mode 0700) that must not exist:

*   `record/`: the record files, copied byte for byte and checked, as `evidence export` does. The copy targets `<dir>/record`, and a retry after a failed check empties that subfolder only.
*   `content/`: every content file that a content field of the copied record names (see "Content fields"), under its digest. With `--no-content`, this folder is left out, for an organization that does not hand prompts to an auditor.
*   `manifest.json`: the file list, one JSON object with exactly the keys `content` (whether content is included), `exported` (the export time), `files` (the `path`, `sha256` and `size` of every other file in the folder, sorted by path), `installation` (the identifier of the last record line, or null), `last_fingerprint` and `release` (the release tag, or null). It has one canonical spelling and at most 16 MiB. [docs/evidence-schema.md](../evidence-schema.md), "The audit folder", gives the rules for its paths.
*   `statement.txt`: the egress statement at export time.
*   `seawall`: a copy of the running binary, read from `/proc/self/exe`, mode 0755. Its digest is in the manifest, with the release tag that the binary was built from (null for a build that is not a release). The release name in the audit folder is not built yet.
*   `verify_chain.py`: a copy of the existing `scripts/verify_chain.py`, which the binary embeds with `include_bytes!`, as `scope::expected_helper_checksum` embeds the helper. An installed binary has no `scripts/` folder.
*   `README.txt`: the commands of CUJ L7, the platform the binary was built for, the release tag, the link to that release's builds and `SHA256SUMS`, the SHA-256 of each release build, how to rebuild the tag and compare (from `docs/reproducible-builds.md`), and how to compare the last fingerprint with an anchor. For a binary that is not a release build, it says so and gives only the rebuild steps.

**The verifier is Rust.** `seawall evidence verify [--anchor <file>] [--content <dir> --manifest <file>] <record>` runs four checks and stops at the first failure:

1.  `manifest`, first part: the form of the manifest, then a walk of the folder that opens no file and follows no link. A link, a special file, a file that is not listed and a listed file that is missing are refused. The record and content arguments must be the folders `record` and `content` beside the manifest. This part comes first, because the chain reader follows links.
2.  `chain`: the chain, with the evidence crate. Without a manifest, a folder with no record file, or with an entry `manifest.json` or `record`, fails first, so the audit folder given as `<record>` never passes.
3.  `anchor`, when given: the last fingerprint against the anchor. With a manifest, an anchor that is a file of the folder is refused first, because an anchor from inside proves nothing. Its canonical path in the folder shows that, or the device and inode of the opened file, which equal those of the manifest or of a listed file. A copy of such an anchor cannot be found.
4.  `manifest`, second part: `last_fingerprint` and `installation` against the record, then each size, then each digest.
5.  `content`: each content file's name against the digest of its bytes, that each content field (see "Content fields") has a file, and that a content field names each content file. When the manifest says that content is not included, it skips this check and prints `not included`.

The folder is untrusted input, and the manifest is not signed: the anchor protects the record, and the record's digests protect the content. The checks live in `crates/evidence/src/audit.rs`, so `evidence export --audit` runs the same code on the copy before it reports success. The subcommand reads only the files it names, so it runs from the export folder with no installation.

**Why `verify_chain.py` stays.** It exists already: the base design's tests and its auditors use it to check a chain with Python alone. This design extends it only as far as it must to keep working: it accepts versions 1 to 4 and the new kinds and states. It gets no content or manifest check. The format for an auditor goes into `docs/evidence-schema.md`.

**Reproducible release builds** (owner decision of 2026-12-18). The targets are `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin` and `x86_64-apple-darwin`. The Linux builds are static, so they run on any Linux of their architecture. The build tool `crates/xtask`, which also builds the helper, builds `seawall` the same way for a workflow and for a person:

*   `cli-build --target <t> [--release <tag>]` builds with the toolchain of `rust-toolchain.toml`, `--locked` and the profile `cli`, into `target/seawall/`. The profile inherits `release` and sets `codegen-units = 1`, `strip = true` and `debug = false`. It is a profile of its own, so the builds of the services stay as they are.
*   `--release` sets `SEAWALL_RELEASE_TAG` for the compile, and `seawall --version` prints it. A value of the caller's environment is removed.
*   The flags, the rustc wrapper and the fixed metadata are those of the helper (check_library.md, "Reproducible builds"). `--remap-path-prefix` keeps the checkout folder and the Cargo home out of the program. No step writes a time, so the build sets no `SOURCE_DATE_EPOCH`.
*   The crate `ring` has C and assembly code. `zig cc` of zig 0.17.1 compiles it for every target, because a pinned Rust toolchain does not fix the C compiler of the host.
*   A macOS target builds on macOS only, because it needs Apple's SDK. `rust-lld` links it, so Apple's linker writes nothing into the program. The program still names the version of libSystem that the SDK gives, so equal macOS builds need the same SDK.
*   The program embeds two build outputs that Git ignores. `helper-build` writes the checksums of the helper and runs first, because the build of the gateway fails without them. `web-build` writes the page of `seawall web`. Without it, the program has no page and so other bytes.
*   `cli-check` builds one target in two folders with different paths, compares the two byte for byte and searches them for paths of the machine. Its copy of the source has the two build outputs too. `scripts/check.sh` runs it for Linux amd64.
*   `sums <dir>` writes `SHA256SUMS`, and `compare <a> <b>` fails unless two files are equal byte for byte.

[docs/reproducible-builds.md](../reproducible-builds.md) gives the steps to rebuild a tag and compare.

The release of the command line is not built yet. The workflow `.github/workflows/release.yml`, which publishes the helper, then also runs `helper-build` and `web-build`, and builds each target of `seawall` twice on GitHub-hosted runners: `ubuntu-26.04` for amd64, the arm64 Linux runner for arm64, and a macOS arm64 runner for both macOS targets. It publishes the builds and `SHA256SUMS` only when every comparison passes. A release without `x86_64-apple-darwin`, because its two builds differ, says so in its notes.

### Threat model

The base design's table holds ([docs/threat-model.md](../threat-model.md)). This design adds rows and changes one:

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| The gateway service (changed) | All of the base design's row. Send prompts of its choice through the model service, one at a time on each route, and on the hosted route up to the spend cap. Write a forged `approval` line, as it can forge any line, which shows only against an anchor kept off the machine | Read the runtime or endpoint key. Raise the cap or reset the month's spend. Send a body without the kind's request fields, or with an output-token limit other than the configured one. Make the model service connect to an address that `model.toml` does not name |
| The model service | Read the prompts it is sent and the keys. Send prompts to any loopback port, and in hosted mode to any address. Spend up to the endpoint account's own limit. Return false outputs | Write the record, reach the gateway socket, approve, reach a target, or reach a non-loopback address in strict local mode while its unit's settings hold |
| The hosted endpoint, or a provider behind it | Read every hosted prompt: the template and the filtered advisory text. Keep it against its terms, as the leak of November 2026 showed. Return a wrong draft | Read the scope file, target names, keys or the record, which no prompt holds. Get a draft run without an approver |
| The endpoint key file | Spend on the account outside Seawall, up to the account's limit | Anything in Seawall |
| The party behind an `own` URL | Read every hosted prompt. When the URL points at a third-party API rather than the operator's runtime, that party's terms apply, and Seawall cannot tell | Read anything that no prompt holds |
| An advisory's author (hostile text) | Write instructions to the model into the advisory: wrong versions, wrong packages, values placed so that they get the `in_input` mark | Get a draft run without an approver. Produce a `reversible` file, a fact outside `package_version`, or free text that reaches the approver |
| Another local program on the loopback address | Bind the runtime's port first and answer in its place, or use the runtime directly when no key is set | Change the record. The model file check covers the file on disk, not the process that answers |
| An operator's account | Add drafts and run model calls on either route, up to the cap | Approve or withdraw. Change `model.toml`, which root owns |
| An approver's account | Approve any `human-only` file, including one that never reports a finding. Read the content store and the record, as a member of `seawall-operators` (see "Approval and withdrawal") | Change a target through an approved file |

The remaining harm of a wrong approved file is a wrong state. The worst case is `clean` on a vulnerable target: a wrong fixed version, a source package name that is not installed, or a binary package with a version of its own (A5). The marks, the import's `no_map` skip and the warning of `draft show` point the approver at the first two. The warning of the import names the third. The remaining harm of the hosted route is a provider that keeps a filtered advisory. Advisories are mostly public text, which is why this design allows it, and strict local mode removes it.

### Test range and CI

*   **CI** (GitHub-hosted runner, `scripts/check.sh`): the stub runs on loopback and serves both routes. Today it serves the local route, and the tests of `crates/modeld` use it. The parts of this section on the hosted route, `crates/systemtests` and the range are not built yet. Unit tests of `modeld` reach it through `env!("CARGO_BIN_EXE_seawall-model-stub")`, because the stub is a second binary of the `modeld` package. The hosted route's tests run a model service built with the feature `test-endpoints`, whose `--endpoint-override` takes an `http` loopback URL for every hosted kind, so each kind reaches the stub with no TLS and no network. `scripts/check.sh` builds the workspace and that second build before the tests. `crates/systemtests/tests/model_flow.rs` starts the stub, the model service and the gateway with temporary folders and a test scope file whose target names, host names, addresses and keys are canaries. The stub writes every request it receives to a folder: the body, and the head with the path. The test fails when a canary appears in any body, when a hosted body lacks its kind's request fields, and when a path is not `/<mode>/v1/chat/completions`. The stub's fault mode is the first path segment of the URL, such as `http://127.0.0.1:<port>/slow/v1`. No secret and no network are needed, so a fork's pull request runs it too.
*   **Range**: `seawall-rangetest import` (no model) and `seawall-rangetest drafts` (the stub on the range host), from the Rust crate `crates/rangetest`, run with the real gateway, helper and range machines, through `scripts/check-integration.sh` on a GitHub-hosted runner, after the range test `seawall-range-test`.
*   **Not in CI**: the real models and the real endpoints. A GitHub-hosted runner has no GPU and 16 GB of memory (assumption A7), and CI holds no endpoint key. The owner runs the OpenRouter run and the evaluation) by hand.

## Alternatives Considered

### Model drafting only, with no structured import

*   **Pros**: One path for every advisory.
*   **Cons**: Extraction from prose has errors that import from data does not have, and the record then holds a model call for every notice that already exists as data.
*   **Decision**: Rejected. This design imports OSV records first and keeps the model for advisories with no record. If the model evaluation shows that the model drafts badly, the import stands on its own.

### Import only, with no model

*   **Pros**: No model service, no stub and no runtime to support.
*   **Cons**: A notice from a vendor, a mailing list or a distribution with no OSV feed has no record to import, and a person writes that file by hand.
*   **Decision**: Rejected by the owner's decision of 2026-12-18, which keeps the local model. The model evaluation's bar decides whether model drafting stays in the release.

### The gateway calls the runtime itself

*   **Pros**: One service fewer.
*   **Cons**: The gateway holds the read key and the record. It gains an HTTP client, the runtime key and a connection to the runtime. A per-unit address limit cannot apply, since the gateway reaches targets on any address over SSH.
*   **Decision**: Rejected. The model service is small: it forwards bytes, and its only state is the month's spend. It is also the one place for the hosted route and its keys.

### An nftables table that limits outbound connections by user

*   **Pros**: Covers every Seawall user with one rule.
*   **Cons**: It is a rule on the operator's firewall, which Seawall does not own. Reading it needs `CAP_NET_ADMIN`, and testing it needs root.
*   **Decision**: Rejected by the owner on 2026-12-18. The unit's own `IPAddressDeny=` and `IPAddressAllow=` settings limit the model service, need no privilege to read, and a non-root test checks them in the unit file.

### A plain-HTTP runtime on another machine of the operator's network

*   **Pros**: The tool's machine needs no GPU, and no TLS to set up.
*   **Cons**: Prompts leave the machine unencrypted, and the statement needs a third form.
*   **Decision**: Rejected. A runtime that the operator runs on another machine, rented or their own, is the hosted route with kind `own`: HTTPS, a key, the spend cap and the statement's hosted claim.

### One adapter for each provider's native API

*   **Pros**: Each provider's own features, such as its structured output mode.
*   **Cons**: One adapter for each provider to write and test, and each one a new path for data to leave.
*   **Decision**: Rejected by the owner on 2026-12-18. `llama-server`, OpenRouter, Nous Portal and the direct providers all accept the OpenAI-compatible chat completions request, so one adapter serves both routes and the endpoint URL is configuration.

### Closed-weight models on the hosted route

*   **Pros**: Higher published scores today.
*   **Cons**: The operator cannot move the same model to their own hardware, and a closed model's weights cannot be pinned by digest on any route.
*   **Decision**: Rejected by the owner. The built-in list holds open-weight models only.

### A full budget engine with a price table

*   **Pros**: An estimate of each call's cost before it is sent.
*   **Cons**: Prices change, and an estimate from token counts misses the calls that fail after the endpoint has billed them.
*   **Decision**: Rejected by the owner. A reservation of `max_call_usd` per call, settled to the reported cost when the reply has one, keeps failed calls in the count with no price table.

### The model writes check-file TOML directly

*   **Pros**: A shorter prompt.
*   **Cons**: Free text can hold keys that the parser refuses, comments that mislead the approver, and formatting that hides a value.
*   **Decision**: Rejected. A list of closed triples, rendered by the gateway, gives one form that the approver reads.

### The model service builds the request body

*   **Pros**: The gateway needs no knowledge of the wire format.
*   **Cons**: The `intent` line is then written before the bytes that leave exist, so it cannot commit to them.
*   **Decision**: Rejected. The gateway filters the advisory, then builds and digests the body before the `intent` line, and the model service forwards it unchanged.

### The prompt as a JSON string inside the request line

*   **Pros**: The base design's framing, one line per message.
*   **Cons**: JSON escaping can grow the text up to six times, so the line limit depends on the content, and the digest covers the unescaped form.
*   **Decision**: Rejected. A header line followed by a counted run of raw bytes keeps the digest on the exact bytes.

### Redact secrets instead of refusing the call

*   **Pros**: The call succeeds more often.
*   **Cons**: A redaction that misses part of a secret keeps the rest, and the operator never learns that the input held one.
*   **Decision**: Rejected. A refusal tells the operator to fix the input (assumption A1).

### Approve check files by id

*   **Pros**: A shorter command.
*   **Cons**: The file under an id can change between the show and the approval.
*   **Decision**: Rejected. The approver names the digest of the bytes that `draft show` printed.

### Keep approved files in their own folder

*   **Pros**: An operator sees the approved set with `ls`.
*   **Cons**: The folder is a second source of truth beside the record, with its own states for a file that is missing or changed.
*   **Decision**: Rejected. One content store, indexed by the record.

### Fixed explanation text for each closed-list value

*   **Pros**: Explains a finding to the operator with no model.
*   **Cons**: A fixed text per value cannot say why a value matters on one target, and it is a table of texts to keep current for every closed-list value of the helper.
*   **Decision**: Deferred to the later entry "Explanations and reversible drafts", which weighs it against model explanations. It is out of the owner's scope for this design.

### A recorded replay of real model outputs as the CI test

*   **Pros**: Tests real output shapes.
*   **Cons**: Replays go stale when the runtime changes its format, and a recording ties CI to one model.
*   **Decision**: Rejected. The stub covers Seawall's handling, the manual OpenRouter run covers a real endpoint, and the model evaluation covers the real model.

### `reqwest` or a hand-written HTTP client in the model service

*   **Pros**: `reqwest` is common. A hand-written client adds no crate.
*   **Cons**: `reqwest` brings an async stack that a blocking service with one call at a time for each route does not need. A hand-written HTTP/1.1 and TLS client is code that this project has to test against every endpoint's replies.
*   **Decision**: Rejected for `ureq` with no default features, plus its `rustls-no-provider` and `platform-verifier` features and `rustls` with the `ring` provider. `rustls` is new to the workspace. `ring` 0.17.14 is already in it, through `russh`. Their dependencies are all on the allowed license list (see "Dependencies").

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Privacy.** In `off` and `local` mode, no prompt or model traffic leaves the machine: the model service connects only to a loopback address. The gateway's SSH connections to targets are as in the base design. In `hosted-and-local` mode, the hosted route sends the template and the filtered advisory text to one endpoint, with the endpoint kind's privacy settings, and nothing else. The egress statement says which holds.
*   **Offline.** In `local` mode, every command of this design works with no internet route. The model evaluation runs the evaluation with the machine's outbound route removed.
*   **Hardware.** With models off, or with only the hosted route, the base design's machine is enough: the model service is one small process. The local route with the default model needs one GPU with 80 GB of memory (assumption A8). The smaller tier runs on 8 to 16 GB of memory, at a lower quality that the model evaluation states.
*   **Rollback.** `mode = "off"` turns model calls off, and `mode = "local"` turns the hosted route off. Approved files keep running until an approver withdraws them. A binary downgrade is not supported once a `v` 4 line exists (see "Record"). Until `seawall uninstall` removes the model service, `docs/install.md` lists the model service's user, unit, drop-in and files to remove by hand.
*   **Upgrade.** `v` 4 lines follow older lines in the same chain. An older verifier refuses a `v` 4 line by its version.
*   **Licenses.** llama.cpp is MIT. The model licenses are in "Choosing the model", read on the model pages on 2026-12-18. Seawall ships no runtime and no model, and the operator accepts their licenses and each endpoint's terms.

## Assumptions

Each assumption names the run or decision that checks it.

*   **A1.** A refusal is better than a redaction for the filter. A redaction that misses part of a secret keeps the rest. Not measured. It is a design choice.
*   **A2.** Hashing the default's model file, about 65 GB, takes under 5 minutes on the evaluation machine. The model evaluation measures it. Local calls during the hash get `busy`.
*   **A3.** 20 reads of approved files cover 16 files, because a package file reads one fact per package and most notices name one to three packages. The evaluation set's fixtures and the first import on the range check it.
*   **A4.** The content files are small enough to keep for the life of the installation: a few KiB a call. No pruning in this design. The model evaluation records the size of the content store after its runs in `docs/model.md`.
*   **A5.** Most binary packages have the version of their source package, or a higher one after a rebuild (a `+bN` suffix). For these, comparing the binary package against the source's fixed version gives the right state. Some binary packages have a version of their own, and for them the state can be wrong. Debian 13 builds `dmsetup` `2:1.02.205-2` from `lvm2` `2.03.31-2`, so `dmsetup` sorts above every fixed version of `lvm2` without an epoch and reads `clean`. The operator who writes the map checks this for each binary package. `seawall-rangetest import` checks it for `libde265` and its binary package `libde265-0` on both range distributions.
*   **A6.** `llama-server` and the hosted endpoints accept the task's schema in `response_format` of type `json_schema`, with `enum` and arrays, and return the model's reasoning text outside `message.content`, so reasoning does not use up `max_output_tokens` before the JSON ends. The model service checks `llama-server` with one manual call, the hosted route checks OpenRouter in its manual run, and the model evaluation checks the token use.
*   **A7.** A standard GitHub-hosted runner for a public repository has no GPU, 16 GB of memory and 14 GB of disk, which cannot hold the default model. From GitHub's documentation of its runners, read again before the evaluation.
*   **A8.** From the model card: `gpt-oss-120b` in MXFP4 fits one GPU with 80 GB of memory. The 8B models need about 5 to 6 GB at 4-bit quantization, an estimate. The model evaluation measures both.
*   **A9.** `systemctl show` prints `IPAddressAllow=localhost` as `127.0.0.0/8` and `::1/128`, and `IPAddressDeny=any` as `0.0.0.0/0` and `::/0`. Measured in containers with systemd as process 1, on Debian 13 (systemd 257.13), Debian 12 (252.39), Ubuntu 24.04 (255.4) and Ubuntu 22.04 (249.11). The order of the entries differs from run to run on the same release, so the statement reads the lists in any order. The fixtures of `tests/statement_tests.rs` hold each form.
*   **A10.** OpenRouter applies `provider.only`, `zdr`, `data_collection` and `allow_fallbacks` as its documentation says, and reports `usage.cost` in each reply. The manual OpenRouter run checks that the reply names an allowed provider and a cost.
*   **A11.** The Nous Portal facts of "Configuration" (Privacy Mode is opt-in, covers Nous's own storage only, and leaves operational metadata and third-party routing outside it) hold at release. They come from secondary sources, and the hosted route's build confirms them on Nous's privacy page.
*   **A12.** The zero-retention terms of each entry of the list of direct providers hold as read on its `read_on` day. The hosted route's build reads them, and each release reads them again (`docs/model.md` names this step).

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A wrong fixed version in an approved file | A vulnerable target reports `clean` | Import from data first. Marks on model drafts. Approval by digest. The model evaluation's bar on wrong versions | Depends on the approver |
| A source package name in a package file | The name is not installed, so the target reports `clean` | The import skips unmapped names. `draft show` warns | A person's or model's file with a source name |
| A binary package with a version of its own, such as `dmsetup` from `lvm2` | The check compares it with a fixed version of the source, so a vulnerable target can report `clean` | The import warns. The operator leaves such a package out of the map | An operator who maps it anyway. A fact for the source package's version is later work |
| Prompt injection through an advisory | A misleading draft | Closed triples, no free text back, `human-only` only, approval | The approver reads a wrong value |
| A secret in operator-supplied text | The secret reaches an endpoint, the content store and the export | The filter refuses known forms on both routes | Unknown forms pass |
| A hosted provider keeps prompts against its terms | Filtered advisory text held by a third party | Request fields and confirmed account settings for each kind, the provider allowlist, the statement's first-hop warning, strict local mode | Not removed on the hosted route |
| Hosted spend above the cap | Cost | Reservation of `max_call_usd` per call, settled to the reported cost. The body's `max_tokens` must equal the configured limit. The operator's own account limit | A call whose real cost is above `max_call_usd`, reported or not, makes the bill exceed the count |
| A target name that is a common word, such as `web` or `debian` | The filter refuses every advisory that holds the word, on both routes | The refusal names `scope_value`, and `docs/model.md` says to rename the target in the scope file | An operator who does not rename it cannot draft from such advisories |
| An `own` URL that points at a third-party API | Prompts reach a party that the operator did not name | The statement's `own` text says that Seawall cannot check who runs the endpoint | Not removed |
| Published scores rank models wrongly for Seawall's task | A weaker default | The evaluation set decides, and each decision has an `evaluation` line | The set has three fixtures |
| The model drafts badly | Drafts rejected, time lost | The model evaluation measures it against a bar. The import does not depend on it | Not removed |
| Another local program answers on the runtime's port | False drafts | The approval. The statement says what Seawall does not control | Not removed |
| The runtime or an endpoint changes its reply format | `bad_output` on every call | `model test` shows it. The stub follows the documented format | The operator pins a runtime version |

--------------------------------------------------------------------------------

## Additional Resources

*   [seawall.md](seawall.md): the base design.
*   [docs/threat-model.md](../threat-model.md), [docs/evidence-schema.md](../evidence-schema.md) and [docs/agents.md](../agents.md).
*   [check_library.md](check_library.md): the check library, which brings record version 2. [domain_assessment.md](domain_assessment.md): domain assessment, which brings record version 3.
*   [OSV schema](https://ossf.github.io/osv-schema/): the ecosystems `Debian:<release>` and `Ubuntu:<yy.mm>[:LTS]`, `ECOSYSTEM` ranges with `fixed` events, and `name` as the source package for both. Read on 2026-12-18.
*   [llama.cpp releases](https://github.com/ggml-org/llama.cpp/releases): MIT.
*   Scores: [Foundation-Sec-8B-Reasoning report, arXiv 2601.21051](https://arxiv.org/html/2601.21051), [RedSage, arXiv 2601.22159](https://arxiv.org/html/2601.22159), [MiST-8B card](https://huggingface.co/dreamgroup/MiST-8B), and the reliability audit of security benchmarks, [arXiv 2609.08765](https://arxiv.org/html/2609.08765). Read on 2026-12-18.
*   Model pages: [openai/gpt-oss-120b](https://huggingface.co/openai/gpt-oss-120b), [dreamgroup/MiST-8B](https://huggingface.co/dreamgroup/MiST-8B), [RISys-Lab/RedSage-Qwen3-8B-Ins](https://huggingface.co/RISys-Lab/RedSage-Qwen3-8B-Ins), [fdtn-ai/Foundation-Sec-8B-Reasoning](https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning). Licenses read on 2026-12-18.
*   Endpoints: [OpenRouter provider routing](https://openrouter.ai/docs/features/provider-routing) for `provider.only`, `zdr` and `data_collection`. Nous Portal at `https://inference-api.nousresearch.com/v1`, privacy terms at [nousresearch.com/privacy](https://nousresearch.com/privacy), to be confirmed before release. Direct provider candidate: [Fireworks AI inference](https://fireworks.ai/product/inference) (zero retention by default for open models), to be confirmed by the hosted route's build.
*   The leaks of November 2026, read on 2026-12-18: [OpenRouter, "Data Processing Incidents on Inference Providers", 2026-11-22](https://openrouter.ai/blog/announcements/data-processing-incidents-on-inference-providers/) (three providers off-boarded and not named, 125 endpoints removed from zero-data-retention eligibility). [Together AI, "Security event: Prompt leakage for requests in June and July of 2026", 2026-11-21](https://www.together.ai/blog/security-event-prompt-leakage-for-requests-in-june-and-july-of-2026) (stored prompt samples of requests to a MiniMax model, GLM-5.2 and Kimi K2.6 downloaded through an exposed repository credential). [Phala, "November Detailed Incident Report", 2026-11-23](https://phala.com/posts/phala-november-detailed-incident-report) (requests to its DeepSeek V4 Flash 0731 deployment on OpenRouter readable by an attacker from 21 October to 1 November 2026). Secondary reports say that some of the stolen requests carried a zero-retention flag. That is not confirmed by these sources, and the design does not rely on it.
*   [DeepSeek privacy policy](https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy-2025-02-14.html): it collects prompts and stores the information it collects on servers in the People's Republic of China. Read on 2026-12-18.
*   Offensive evaluation: [US CAISI's assessment of GLM-5.3, 2026-09-17](https://www.nist.gov/news-events/news/2026/09/caisis-assessment-zais-glm-53-cyber-capabilities).
*   [ureq on crates.io](https://crates.io/crates/ureq): 3.6.0, MIT OR Apache-2.0.

## Future Improvements

*   **Explanations and reversible drafts.** The later entry of "Non-Goals": `seawall explain`, and model-drafted reversible files behind their own approval rules. It reuses this design's routes, privacy settings and spend cap.
*   **Models for the later design "Attack sandbox and benchmark".** For offensive use, GLM-5.3 comes first: it is the only open-weight model that an independent government evaluator, US CAISI, ranks top among open models for offensive tasks (assessment of 2026-09-17). Kimi K3.1 Pro (open weights since November 2026, a 2.8T-parameter mixture of experts under a custom license) and DeepSeek V4.1 are measured beside it. Neither has an independent cyber evaluation yet. These models need datacenter hardware: GLM-5.3 needs about 420 to 450 GB at 4-bit quantization, or eight 80 GB GPUs, by estimate. That design reaches them through this design's hosted route or on rented GPUs (kind `own`), and runs its sandbox on a second machine.
*   **A fact for a source package's version,** so that a package file can name the source package that OSV and notices name, and a binary package with a version of its own can be checked (A5).
*   **Signed shared check files.** The later design "Shared fixes" can feed the same draft and approval path, with a check of the signer before approval.

## Detailed Implementation Plan

Paths are relative to the repository root. Each change adds its checks to `scripts/check.sh` or to the range tests in the same pull request as its code, and leaves `scripts/check.sh` passing (rule 12). Every new component, test program and tool is Rust (owner, 2026-12-18). The plan changes existing shell scripts (`scripts/check.sh`, `scripts/check-integration.sh`, `scripts/tests/test_packaging.sh`, `test_check_integration.sh` and `test_verify_chain.sh`) and the existing Python script `scripts/verify_chain.py` only where they already do the job, and adds no new shell or Python file.

### Dependencies

Checked on 2026-12-18 with `cargo info`, `cargo tree` and `cargo metadata`. Each is checked again on the day it is added (rule 20).

| Need | Crate | Version | Features | Used by | License |
| --- | --- | --- | --- | --- | --- |
| HTTP client of the model service | `ureq` | 3.6.0 | `default-features = false`. The hosted route adds `rustls-no-provider` and `platform-verifier` | `modeld` | MIT OR Apache-2.0 |
| TLS of the hosted route | `rustls` | 0.23.49 | `default-features = false`, `ring`, `std`, `tls12` | `modeld` | Apache-2.0 OR ISC OR MIT |
| Peer user id, user lookup | `nix` | 0.32.0 | `socket`, `user` | `modeld` (`user`, and `socket` for its tests), and `model` with its copy of `peer_uid` | MIT |
| JSON | `serde`, `serde_json` | 1.0.230, 1.0.157 | `derive`, `float_roundtrip` | `checks` (default features, no `float_roundtrip`), `model` (`raw_value`, no `float_roundtrip`), `modeld` (`serde_json` with default features), `systemtests`, `rangetest` | MIT OR Apache-2.0 |
| Digests | `sha2` | 0.11.3 | Default | `model`, `modeld`, `cli` (new), `systemtests` | MIT OR Apache-2.0 |
| Command line | `clap` | 4.6.10 | `derive` | `modeld` | MIT OR Apache-2.0 |
| TOML | `toml` | 1.2.3 | `default-features = false`, `std`, `parse`, `serde`, as in the gateway | `model` | MIT OR Apache-2.0 |

`ureq` with no default features pulls `base64` 0.23.1, `bytes` 1.12.2, `http` 1.6.0, `httparse` 1.10.1, `itoa` 1.0.19, `log` 0.4.35, `percent-encoding` 2.3.2, `ureq-proto` 0.7.2 and `utf8-zero` 0.8.1. The TLS features of the hosted route add `rustls-platform-verifier` 0.7.1, `rustls-native-certs` 0.8.5 (the system's root certificates on Linux), `openssl-probe` 0.2.2, `rustls-pki-types` 1.16.0, `rustls-webpki` 0.103.17, `subtle` 2.6.1, `untrusted` 0.9.0 and `zeroize` 1.9.2. `rustls` is new to the workspace. `ring` 0.17.14 is already in it, through `russh`. Their licenses are MIT, Apache-2.0, ISC, BSD-3-Clause or a choice among them, which `deny.toml` allows. The crates that `Cargo.lock` already has come at the same versions. `cc`, a build dependency of `ring`, wants a newer patch version than the locked one, and Cargo resolves one version for the workspace, so no duplicate appears. **`deny.toml` does not change.** A change whose `cargo deny check` asks for a change stops and reports to the owner. The stub uses `std::net` only. No new binary uses `tokio`.

| Tool or service outside Cargo | Version on 2026-12-18 | Note |
| --- | --- | --- |
| llama.cpp `llama-server` | The newest build tag on the day of the build, recorded in `docs/model.md` | Installed by the operator. The project tags each build (`bNNNNN`) and publishes the Linux builds with them |
| `gpt-oss-120b` MXFP4 GGUF | The file's digest goes into `docs/model.md` | Downloaded by the operator |
| OpenRouter, Nous Portal, direct providers | Their documentation and terms on the day of the build, linked in `docs/model.md` | The operator's account and key |

Crate order, each depending only on those before it: `evidence`. `protocol`. `advisories` (uses `protocol`). `checks` (uses `advisories` and `protocol`). `copy-rules` (uses `protocol`). `model` (uses `checks` and `copy-rules`). `gateway` (uses `checks`, `evidence` and `protocol`, and the new `model`). `modeld`, new (uses `model`). `cli` (uses `evidence`, `gateway` and `protocol`, and the new `model`). `systemtests` and `rangetest` (tools, `publish = false`, use `evidence` and `model`, and run the binaries of the others).

### Target Files to Create/Modify

#### 1. Repository root

*   `Cargo.toml` (Modify): `members` adds `crates/rangetest`, `crates/model`, `crates/modeld` and `crates/systemtests`. The profile `cli` holds the settings of "Reproducible release builds".
*   `.github/workflows/release.yml` (Modify): on a pushed tag, the builds, comparisons and release of the command line, as "Reproducible release builds" says. It is not a gate file.
*   `Cargo.lock` (Modify): the new dependencies.
*   `deny.toml`: no change (see "Dependencies").
*   `.gitleaks.toml`: no change. The tests build their key-shaped strings at run time, as the gateway tests already do.
*   `README.md`, `llms.txt` (Modify): the new commands and documents, and where the release builds are.
*   `AGENTS.md` (Modify): "The integration check" names the range steps `import` and `drafts`.

#### 2. `crates/evidence/`

*   `src/event.rs` (Modify): `VERSION` becomes 4. `Kind` gains `ModelCall`, `Draft`, `Withdrawal` and `Evaluation`, for which `Kind::exists_in(version)` holds from version 4. `State` gains `Answered` and `Refused`. `Kind::allows(version, state)` gains, from version 4, the row `ModelCall` with `Answered`, `Failed` or `Refused`.
*   `src/lib.rs`: no change for the version. The message of an unknown version comes from the constants and reads "v is 5, not from 1 to 4".
*   `src/audit.rs` (Create): the manifest format, the content fields of each kind, and `verify_export(record, list, anchor)`, where `list` is the content folder and the manifest together, or none. Its error names the check, the reason, the detail and the fingerprint when it is known.
*   `tests/chain_tests.rs` (Modify): new cases: a chain of `v` 1, 2, 3 and 4 lines, a `v` 3 line with kind `draft`, a `v` 4 line followed by a `v` 3 line, a `v` 5 line, `Writer::open` after a `v` 4 line. The samples `v1/`, `mixed/` and `v3/` and their `SAMPLE_MAX_BYTES` (1420) stay as they are. `v3/` is frozen like the other two.
*   `tests/sample/v4/` (Create): written by the crate with `EVIDENCE_BLESS=1` in the existing way, with `SAMPLE_V4_MAX_BYTES = 4096`. It holds the 23 lines of `tests/sample/v3/`, then eight `v` 4 lines, and its last fingerprint. The eight are one line of each new kind and state, the `intent` line of a call and the `approval` line of a draft. The `approval` line lets a test lower the `v` of a line whose kind `v` 3 also has. Each line is under 2 KiB, so version 4 lines share a file.
*   `tests/audit_tests.rs` (Create): a good export, each tampered case, a manifest that says no content. It writes the fixed sample folder `tests/sample/audit/`.
*   `README.md` (Modify): version 4, the new sample and `audit.rs`.

#### 3. `crates/checks/`

*   `Cargo.toml` (Modify): `advisories`, for its releases, and `serde_json`.
*   `src/lib.rs` (Modify): `valid_id` becomes public. The Debian version check is public in `protocol::debver`. `Check::needed_reads()` already gives the pairs that a check reads, for the read bound.
*   `src/draft.rs` (Create): `Triple`, `Map`, `render(id, &[Triple], &Map) -> Result<String, DraftError>`, `triples(&Check) -> Vec<Triple>` for the round-trip test, and `marks(advisory, &[Triple]) -> Vec<Mark>`, with the triple checks and the token rule of "Model drafts".
*   `src/osv.rs` (Create): `convert(json: &str, &Map) -> Result<Import, OsvError>`, where `Import` holds the triples and the skipped entries with `unfixed`, `no_map` or `other_ecosystem`, and `OsvError` is `osv_invalid`, `osv_ambiguous` or `osv_no_fixed`.
*   `tests/draft_tests.rs` (Create): rendering is stable byte for byte. The package file of `checks-library/` round-trips: parse, `triples`, render, parse gives an equal `Check`. Package names with and without `+`, `.` and `-`. Each triple check. Marks: a whole token, a value inside a longer version, a value at the start and end of the text, a value next to `+`, `~`, `:` and `-`, an absent value.
*   `tests/osv_tests.rs` (Create): one case for each rule of "Structured import".
*   `tests/fixtures/osv/` (Create): a Debian record and an Ubuntu record for `libde265` with the fixed versions of `range/machines.toml` (`1.1.3-0+deb13u1` for Debian 13, `1.0.15-1ubuntu0.2` for Ubuntu 24.04), a record with an `Ubuntu:Pro:` entry, an unfixed entry, two fixed versions for one release, another ecosystem only, and a record that is not JSON.
*   `README.md` (Modify).
*   `checks-library/README.md` (Modify): built-in files against approved files.

#### 4. `crates/model/`

Built today: `Cargo.toml`, `src/lib.rs`, `src/wire.rs`, `src/config.rs`, `src/open_models.rs`, `src/chat.rs`, `src/schema.rs`, `src/templates.rs`, `src/filter.rs`, `src/pseudonym.rs`, `src/statement.rs`, `templates/draft_check.txt`, `fixtures/test_advisory.txt`, `fixtures/test_answer.json`, `tests/wire_tests.rs`, `tests/config_tests.rs`, `tests/chat_tests.rs`, `tests/filter_tests.rs`, `tests/pseudonym_tests.rs`, `tests/statement_tests.rs` and `README.md`, each without its hosted part. The other files are not built yet.

*   `Cargo.toml`: no network dependency. `checks`, `copy-rules`, `nix`, `serde`, `serde_json`, `sha2`, `toml`.
*   `src/lib.rs`: `Route` and `Reason`, the closed list of the reasons of the model service. Not built yet: `Task` (`draft_check`), `EndpointKind` and the reasons of the gateway's model flow.
*   `src/wire.rs`: the request and response headers, `read_header` (at most 4096 bytes), `read_body` (exactly `n` bytes), `write_request` and `write_response`, and `peer_uid`, a copy of the function in `crates/gateway/src/main.rs` with its two platform forms.
*   `src/config.rs` (the hosted route adds hosted table): `model.toml` and its rules, and `open_regular`, which opens a regular file without blocking. The model service also uses it for the key file and the model file.
*   `src/open_models.rs`: the built-in list of open-weight model ids, each with its license and a link to its card. It holds `openai/gpt-oss-120b`, the only model of "Choosing the model" that OpenRouter lists, since an id is spelled as OpenRouter spells it. The hosted route's `model` key uses the list, and the local route does not.
*   `providers.toml` and `src/providers.rs` (Create): the list of direct providers, whose first comment says why Together AI is not on it, and its parser, with the closed lists of `confirmed` values and `request_fields` keys.
*   `src/chat.rs` (the hosted route adds the hosted part of `check_request_fields`): `check_request_fields(body, route_config) -> Result<(), Reason>`. `build(&Inputs) -> Vec<u8>` and `parse(bytes) -> Answer` for the chat completions format with `response_format` of type `json_schema`. `Answer` holds the triples or an `AnswerError`, the two token counts and the model name. `AnswerError` is `BadOutput` or `TooManyPackages`. It is not a `Reason`, because the model service never sends it. The hosted route adds its request fields to `Inputs`.
*   `src/schema.rs`: the schema of `draft_check`, with the distributions of `checks::draft::DISTRIBUTIONS`, and `read(content) -> Result<Vec<Triple>, AnswerError>`.
*   `src/templates.rs`: the template and its digest, through `include_str!` and a `OnceLock`, and the advisory of `model test` with its answer.
*   `templates/draft_check.txt`: the instructions. Plain text, outside the reach of `scripts/check_docs.py`, so its digest changes only when the template changes.
*   `fixtures/test_advisory.txt` and `fixtures/test_answer.json`: the made-up advisory of `model test` and its answer.
*   `fixtures/eval/<name>/advisory.txt`, `answer.json` and `map.json` (Create), for the names `curl`, `libde265` and `sudo`. `advisory.txt` is a notice in the form of a Debian or Ubuntu security notice. `answer.json` is `{"packages":[{"package":<binary>,"distribution":<one of the five>,"fixed_version":<version>}]}`, the triples after the map, in the order of "The draft form and its rendering". `map.json` is `{<source>:[<binary>,...]}`. The `libde265` fixture names the source package `libde265` with `1.1.3-0+deb13u1` for `debian 13` and `1.0.15-1ubuntu0.2` for `ubuntu 24.04`, the fixed versions of `range/machines.toml`, and its map is `{"libde265":["libde265-0"]}`.
*   `src/eval.rs` (Create): embeds the evaluation set with `include_bytes!`. `eval_set_sha256` is the SHA-256 of the concatenation, for each fixture in name order and each of its files in the order `advisory.txt`, `answer.json`, `map.json`, of `<name>/<file>`, a line feed, the byte count in decimal, a line feed, and the bytes. It also gives `accepted(run_triples, answer)` and `wrong_in_input(run_triples, answer, marks)`.
*   `src/filter.rs`: `check(text, &ScopeValues, installation) -> Result<Filtered, Refusal>`, with the four reasons. The check for a private key is `has_private_key` of `crates/copy-rules/src/forms.rs`. The gateway fills `ScopeValues` from the scope file, because `gateway` comes after `model` in the crate order.
*   `src/pseudonym.rs`: `Pseudonyms::new(route, names)`, target names to `target-1` and onward in scope file order, and `field(name)`, what a typed target field holds.
*   `src/statement.rs` (the hosted route adds hosted claims): `Unit::parse(output) -> Option<Unit>` reads the output of `systemctl show`: at most 64 KiB of UTF-8 with each property exactly once and no control character. `Statement::new(path, config, unit)` gives the text lines and the JSON fields. The module starts no program.
*   `tests/wire_tests.rs`, `tests/config_tests.rs` (each rule of each route and kind, `default_route` in each mode, strict local mode, an id outside the list, the URL path rule), `tests/chat_tests.rs` (the body of each route and kind, a body missing each field, another `max_tokens`), `tests/filter_tests.rs` (each reason, and a target name that is a common word), `tests/pseudonym_tests.rs` (both routes). `tests/providers_tests.rs` (Create). `tests/eval_tests.rs` (Create): the digest rule and the counts. The filter tests build their key-shaped strings at run time.
*   `tests/statement_tests.rs` and `tests/fixtures/statement/<case>.txt`: one fixture for each claim: `off`, `local_unit_ok`, `local_unit_unread` and `local_unit_wider`. The hosted route adds one `hosted_<kind>` for each kind, and `test_build` (not built yet). `tests/fixtures/systemctl/` holds the output of `systemctl show`, named by its release.
*   `README.md` (Create): the files, the test command and the design sections.

#### 5. `crates/modeld/`

Built today, each without its hosted part: `Cargo.toml`, `src/lib.rs`, `src/main.rs`, `src/forward.rs`, `src/digest.rs`, `src/bin/seawall-model-stub.rs`, `tests/modeld_tests.rs`, `tests/common/mod.rs` and `README.md`. `src/spend.rs`, `tests/fixtures/stub_libde265.json`, the feature `test-endpoints` and the dependency `rustls` are not built yet.

*   `Cargo.toml`: a small library and the binaries `seawall-modeld` (`src/main.rs`) and `seawall-model-stub` (`src/bin/seawall-model-stub.rs`). `clap`, `model`, `nix`, `serde_json`, `sha2`, `ureq`, and `rustls`. `[features]` has `default = []` and `test-endpoints = []`.
*   `src/main.rs`: arguments, user lookup and start.
*   `src/lib.rs`: `bind`, `Service` and `serve`: socket, caller check, connection limit, deadlines, `status` and `call`, one call at a time for each route, the refusal order. It is a library so that a test can run the service with short limits (`Limits`).
*   `src/forward.rs` (the hosted route adds TLS): the key file, and the call with `ureq` to the route's URL with `/chat/completions` after it: a connect timeout of 5 seconds (10 for the hosted route), a global timeout of `timeout_seconds`, no proxy, HTTP status codes returned rather than raised as errors, and the body read to at most 262144 bytes plus one. With the hosted route, TLS through `rustls` with the `ring` provider and the platform verifier.
*   `src/digest.rs`: the model file check and when it runs again.
*   `src/spend.rs` (Create): the spend file, the month, the reservation and the settlement.
*   `src/bin/seawall-model-stub.rs` (the hosted route adds modes `rate_limit` and `cost`): a server on `std::net` only, on `127.0.0.1` and a port from `--port` (0, the default, picks one). Its first line is `listening on 127.0.0.1:<port>`. It answers `POST /<mode>/v1/chat/completions`, and any other request with HTTP 404. It writes each request to the empty folder of `--bodies <dir>` before it answers: `<n>.head` with the request line and the headers, and `<n>.body` with the raw body. `<n>` has six digits and counts from 1. `--answer <file>` names a file whose bytes become `choices[0].message.content` of the reply `{"id":"stub","object":"chat.completion","model":<the request's model>,"choices":[{"index":0,"message":{"role":"assistant","content":<file>},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`. Modes: `ok`, `schema_break`, `bad_json`, `server_error` (HTTP 500 with a body over 4 KiB), `rate_limit` (HTTP 429), `slow` (no reply, held until the caller closes), `huge` (300 KiB), `close` (closes with no reply), and `cost` (`ok` with `"cost":0.0012` in `usage`).
*   `tests/fixtures/stub_libde265.json` (Create): the content that the stub returns for `libde265`, the triples before the map: `libde265` with the two fixed versions of the evaluation fixture.
*   `tests/modeld_tests.rs` (the hosted route adds its cases): against the stub: each mode, each refusal of the order, `busy`, `config_changed`, the model file check, the exact path, no proxy, the key, the limits of a connection, a wrong caller (`--gateway-user nobody` against the test's own user) and the right caller (`--gateway-user` set to the test's own user). With the hosted route, under `#[cfg(feature = "test-endpoints")]`: each kind through the override, the override's URL rule, each hosted refusal, the reservation, the settlement and its rounding, the month roll-over with a spend file of the previous month, a spend file that cannot be read.
*   `README.md` (the hosted route adds the feature): the arguments, the files, the test command and the design sections.

#### 6. `crates/gateway/`

*   `Cargo.toml` (Modify): `model`.
*   `src/main.rs` (Modify): `--content <dir>`, default `/var/lib/seawall/content`. `--model-socket <path>` and `--model-user <name>`, default `seawall-model`. A `--model-user` that does not exist is skipped with one log line, so a machine with no model service starts. With no `--model-socket`, `draft_new`, `model_test` and `model_evaluate` are `model_off`. `OPERATIONS` grows by 6, `APPROVER_ONLY` gains `check_approve` and `check_withdraw`. `identify` gives the model user no role. `peer_uid` comes from `model::wire`, and the gateway's copy is removed.
*   `src/content.rs` (Create): write and read by digest.
*   `src/startup.rs` (Create): the start-up read. Not built yet: the `intent` lines with no `model_call` line.
*   `src/drafts.rs` (Create): the state and the rules of `draft_add`, `check_approve` and `check_withdraw`. `src/main.rs` holds the order of their steps. Not built yet: `draft_new`.
*   `src/model_flow.rs` (Create): `status`, the route lock, route choice, prompt with request fields and the pseudonym map, `intent`, `call`, content, `model_call`, `model_test`, `model_evaluate` and the `evaluation` line.
*   `src/check_flow.rs` (Modify): approved files, one read per pair, `skipped`.
*   `tests/gateway_tests.rs` (Modify): each new operation, role and refusal, and which line each refusal writes. A changed, missing and unparsable approved file. The start-up read with approved, withdrawn and interrupted lines. A `--model-user` that does not exist. The route lock. The route choice, the hosted request fields and pseudonym map in the prompt, `model_evaluate` and its `evaluation` line. The model flow against an in-process fake model service: a thread that serves the wire protocol on a socket in the test's folder, with canned `status` and `call` replies and no caller check.
*   `README.md` (Modify): the new arguments.

#### 7. `crates/cli/`

*   `Cargo.toml` (Modify): `checks` and `sha2`, `model`.
*   `src/main.rs` (Modify). Every command follows the base design's output rule (design, `crates/cli/`): text lines, `seawall: <text>` on standard error for an error, `fingerprint: <fp>` or `fingerprint: unknown` last, `--json` for one object with `ok`, `error`, `detail`, the command's fields and `fingerprint`, and exit 0, 2 for a usage error, 1 otherwise. A failed connection or a timeout is `gateway_unreachable`, and a response that is not of the gateway's form is `bad_response`. The commands that use the socket take `--socket <path>`, default `/run/seawall/gateway.sock`, and have a write timeout of 60 seconds.
    *   `check draft add <file>` reads the file, refuses locally with `input_too_large` (over 24 KiB) or `input_not_text`, and sends `draft_add`. Read timeout 120 seconds: a file write and a record line, plus a minute. Largest response 1 MiB. It prints `draft: <digest> <id> valid` or `draft: <digest> <id> invalid <reason>` (JSON `digest`, `id`, `valid`, `reason`). A refusal prints `draft add refused: <reason>`. Exit 0 when a valid draft is stored.
    *   `check draft import --osv <file> --id <id> [--map <source>=<binary>[,<binary>...]]...` reads at most 1 MiB, converts it locally and prints `skipped: <source> <ecosystem> <unfixed|no_map|other_ecosystem>` for each skip. When a triple is left, it also prints the line "The fixed versions are those of the source package. A binary package with a version of its own can read clean on a vulnerable target. Check that each mapped package has the version of its source." A conversion error exits 1 with `osv_unreadable`, `osv_invalid`, `osv_ambiguous` or `osv_no_fixed` and sends nothing. Then it sends `draft_add` with `source`, with the timeouts, size and output of `draft add` (JSON adds `skipped` and `warning`).
    *   `check draft list [--record <dir>]` reads the record itself, as `status` does, once more after 100 ms when the first read fails. It prints one line for each `draft` line in record order: `<digest> <id> <origin> valid|invalid approved|withdrawn|-` (JSON `drafts`, each with `digest`, `id`, `origin`, `valid`, `reason`, `status`, `seq`, `time`), then the fingerprint. Exit 0 when the record verifies.
    *   `check draft show <digest> [--record <dir>] [--content <dir>]` (model drafts add marks) reads the `draft` line and the content file and checks the digest. It prints the TOML with every control character but the line feed removed, then `origin:`, the `source` or the model lines (`model:`, `prompt:`, `output:`), and one `mark:` line for each triple of a model draft: `<package> <distribution> <fixed> package=<mark> version=<mark>`. It ends with the line "A package that is not installed under this name reads not-installed, which is clean. Check that each name is a binary package." and the fingerprint. JSON: `digest`, `id`, `text`, `origin`, `source`, `model_call`, `marks`. `draft_unknown`, `content_missing` and `content_mismatch` exit 1.
    *   `check approve <digest>` sends `check_approve`. Read timeout 120 seconds. Largest response 1 MiB. It prints `approved: <id> <digest>` (JSON `id`, `digest`) or `check approve refused: <reason>`. Exit 0 on approval.
    *   `check withdraw <id>`: as `check approve`, with `check_withdraw`, `withdrawn: <id> <digest>` and `check withdraw refused: <reason>`.
    *   `check` (changed): its limits stay as they are, from "Loading approved files in a check". For each entry of `skipped` it prints `skipped: <check> <reason>` before the fingerprint. The exit code is 0 when every entry is `clean` and `skipped` is empty.
    *   `model statement [--config <file>]`, default `/etc/seawall/model.toml`, reads the file and runs `systemctl show seawall-modeld.service --no-pager --property=LoadState,ActiveState,User,IPAddressDeny,IPAddressAllow` with one timeout of 10 seconds for its output and its exit (the hosted route adds the property `ExecStart`). A missing `systemctl`, an exit other than 0, a timeout or an answer that is not whole counts as "not read", and the exit code stays 0. `src/commands/model.rs` holds the command. It prints the lines of "The egress statement" and `fingerprint: unknown`, since it reads no record (JSON `config_path`, `config_found`, `mode`, `default_route`, `local` and `hosted`, each null or the route's fields, `service` (null when not read), `prompt_holds`, `prompt_never_takes`, `prompt_limit`, `connections`, `claims`, `config_sha256`). `hosted` is always null today. Exit 0 when the file is missing or valid, 1 with `config_invalid` and no statement otherwise.
    *   `model test [--route <r>]` (the hosted route adds `--route hosted`) sends `model_test`. Read timeout 1030 seconds: the gateway's 970 seconds for `status` and the call, plus a minute. Largest response 1 MiB. It prints `route: <route> <url>`, `model: <model> (<model_file>)`, `state: <state> [<reason>]`, `cost: <usd> (<cost_source>)` for the hosted route, `prompt: <sha>`, `output: <sha>`, `elapsed: <s> s` and `expected answer: yes|no` (JSON the `model_call` object, `packages`, `expected`). Exit 0 when the state is `answered`.
    *   `check draft new --advisory <file> --id <id> [--map ...] [--route <r>]` (the hosted route adds `--route hosted`) checks the file as `draft add` does and sends `draft_new`. Read timeout 1030 seconds. Largest response 1 MiB. It prints the line of `draft add` and the lines of `model test` but the expected answer. A refusal prints `draft new refused: <reason>` and, for `outbound_refused`, the filter's reason. Exit 0 when a valid draft is stored.
    *   `model evaluate [--runs <n>] [--route <r>]` sends `model_evaluate`. Read timeout: 10 seconds for the one `status`, plus runs × fixtures × 960 seconds, plus a minute, which is 28870 seconds for 10 runs of the 3 fixtures. Largest response 1 MiB. It prints one line for each fixture, `fixture: <name> accepted <a>/<n> failed <f> wrong_in_input <w>`, then `default bar: met|not met`, `option bar: met|not met` (JSON `fixtures`, `meets_default_bar`, `meets_option_bar`) and the fingerprint. Exit 0 when the evaluation ran, whatever the bars. Other model operations on the route get `busy` meanwhile.
*   `evidence export --audit <dir> [--record <dir>] [--content <dir>] [--config <file>] [--no-content]` copies the record into `<dir>/record` as `evidence export` does, then copies the files of the content fields, writes the statement, the binary copy, `verify_chain.py`, the manifest and `README.txt`, and runs `evidence::audit::verify_export` on the copy. A copy that does not verify is removed. It prints `exported <n> files to <dir>`, `content: <n> files` (JSON `dir`, `files`, `content_files`) and the fingerprint of the copy. A content file that a line names and that is missing exits 1 with `content_missing`, unless `--no-content`.
    *   `evidence verify [--anchor <file>] [--content <dir> --manifest <file>] <record>` runs `evidence::audit::verify_export` and reads nothing else, so it needs no configuration or gateway. It prints `chain: ok <fingerprint>`, `anchor: ok|not given`, `manifest: ok <n> files|not given`, `content: ok <n> files|not included|not given` (JSON `chain`, `anchor`, `manifest`, `content`, `manifest_files`, `content_files`), or the first failed check as `<check>: <reason>` (JSON `check`), and the fingerprint. Exit 0 when every check passes.
    *   `--version` prints `seawall <crate version> <release tag or "not a release build">`, the tag from `option_env!("SEAWALL_RELEASE_TAG")`.
*   `tests/cli_tests.rs` (Modify): against a fake gateway socket and records written with the evidence crate. `draft add`: valid, invalid, too large, not text, refused. `import`: each conversion error, each skip, the request it sends. `draft list` and `draft show`: approved, withdrawn, invalid, a model draft with marks, a missing and a changed content file. `approve` and `withdraw`: success and each refusal. `check` with `skipped` and a response over 1 MiB. `model statement` with each claim, with `systemctl` replaced by a test binary on `PATH` that the test writes from Rust. `model test`, `draft new` and `model evaluate`: each state, each route. `evidence verify`: each check. `evidence export --audit`: with and without content, a missing content file. Each case in text and `--json`.
*   `README.md` (Modify).

#### 8. `packaging/`

*   `seawall-gatewayd.service` (Modify): a second line `StateDirectory=seawall/content` after the existing one, so the first line that `test_packaging.sh` reads stays `seawall/record`. `ExecStart=` adds `--content /var/lib/seawall/content` and `--model-socket /run/seawall-model/model.sock`. Both go before `--read-key`, because `test_packaging.sh` matches `--read-key /var/lib/seawall/keys/gw/read'` at the end of the line.
*   `seawall-modeld.service` (Create, and the hosted route adds `StateDirectory=`): `User=seawall-model`, `Group=seawall-model`, `UMask=0077`, `RuntimeDirectory=seawall-model`, `RuntimeDirectoryMode=0755`, `ExecStart=/usr/local/bin/seawall-modeld --socket /run/seawall-model/model.sock --config /etc/seawall/model.toml --gateway-user seawall-gw`, `Restart=on-failure`, `RestartSec=5s`, the hardening lines of `seawall-gatewayd.service` from `NoNewPrivileges=yes` to `CapabilityBoundingSet=`, then `IPAddressDeny=any` and `IPAddressAllow=localhost`. With the hosted route, `StateDirectory=seawall-model` with `StateDirectoryMode=0700` holds the spend file. No credential: the key files are read directly.
*   `seawall-modeld-hosted.conf` (Create): the drop-in for the hosted route, installed as `/etc/systemd/system/seawall-modeld.service.d/hosted.conf`, with an empty `IPAddressDeny=`.
*   `sysusers.conf` (Modify): `u seawall-model - "Seawall model service" - /usr/sbin/nologin`.
*   `model.toml` (Create, and the hosted route adds hosted tables): installed as `/etc/seawall/model.toml.example` (root, 0644), with `mode = "off"`, a commented `[local]` table with `url = "http://127.0.0.1:8080/v1"`, and a commented `[hosted]` table for each kind.
*   `llama-server.service.example` (Create): an example unit for `llama-server` on `127.0.0.1:8080` under its own user, with the model path, `LoadCredential=api-key:/etc/seawall/model-local-key`, and `--api-key-file` naming that credential in `$CREDENTIALS_DIRECTORY`. Systemd copies the root-owned key for the unit, so the runtime's user needs no read access to the file.
*   `scripts/tests/test_packaging.sh` (Modify): the second `StateDirectory=` line and `--content`. The model unit's `User=`, `RuntimeDirectory=` and socket agree with the gateway's `--model-socket`, its `--gateway-user` is the gateway's `User=`, it holds `IPAddressDeny=any` and `IPAddressAllow=localhost`, `sysusers.conf` has `seawall-model`, and the example `model.toml` holds `mode = "off"`. With the hosted route: the drop-in empties `IPAddressDeny=` and nothing else, the model unit's `ExecStart=` has no `--endpoint-override`, `crates/modeld/Cargo.toml` has `default = []`, and the build line of `docs/install.md` has no `--features`.

#### 9. `scripts/`

*   `verify_chain.py` (Modify): versions 1 to 4, kinds and states by version, no lower `v`. Nothing more: the content and manifest checks are Rust (`seawall evidence verify`).
*   `tests/test_verify_chain.sh` (Modify): the `v` 4 sample and edited copies.
*   `check.sh` (Modify): in the Rust block, a `build` step before `test`: `cargo build --workspace --locked`, and `cargo build -p modeld --features test-endpoints --locked --target-dir target/test-endpoints`. With the hosted route, after the existing steps of the same name, `cargo clippy -p modeld --all-targets --features test-endpoints --locked -- -D warnings` and `cargo test -p modeld --features test-endpoints --locked`. That last line runs with `test_mode=skip`, as `test-ranges` does, so it runs only the tests that the step `test` did not run, and `test_mode=refuse` follows it. It is not a gate file.
*   `check-integration.sh` (Modify): after `seawall-range-test`, runs `target/debug/seawall-rangetest import <dir>/run` and then `target/debug/seawall-rangetest drafts <dir>/run`, built by the same `cargo build --workspace --locked` that the range already uses. It is a gate file (rule 8): the pull request body names it under `## Gate changes` and the owner posts the comment `Accepted by: owner <full sha>`.
*   `tests/test_check_integration.sh` (Modify): the new steps, with a stub `seawall-rangetest`.
*   `README.md` (Modify): the new steps.

#### 10. `crates/systemtests/` (Create)

A test-only package (`publish = false`) whose integration tests start the real binaries. It finds them in `target/debug`, or in `$CARGO_TARGET_DIR/debug` when that is set, and the hosted build in `target/test-endpoints/debug`. A missing binary fails the test with the `cargo build` command to run. `scripts/check.sh` builds them first.

*   `Cargo.toml`, `src/lib.rs`: binary lookup, temporary folders, the canary scope file, starting and stopping the stub, the model service and the gateway (with `--gateway-user` and the approvers group set to the current user and its primary group).
*   `tests/model_flow.rs`: `model test`, each fault mode, `draft new`, `draft show`, `check approve` and each filter fixture, `model evaluate --runs 2` and `busy` during an evaluation, and each kind through `--endpoint-override`, each hosted refusal, `--route hosted` in strict local mode, and the cap. It checks the bodies that the stub saved for canaries, for each kind's request fields and for the path, and the record with `seawall evidence verify`.
*   `tests/audit_export.rs`: an export of a model flow run, verified by the copied binary from inside the export folder, three tampered copies, a `--no-content` export, and `python3 verify_chain.py --anchor` on the exported record.
*   `README.md`.

#### 11. `crates/rangetest/` (Create)

A tool-only package (`publish = false`) with the binary `seawall-rangetest`, which replaces new range scripts. It reads the run folder that `range/up.sh` writes, as `seawall-range-test` does, runs `seawall` commands with `--json`, and checks their output.

*   `src/main.rs`: subcommands `import <run dir>`, `drafts <run dir>` and `evaluate --out <file>`.
*   `src/import.rs`, `src/drafts.rs`: the checks of "Range tests" in "Verification Plan", asserting on the `check --json` entries whose check id is the approved id.
*   `src/evaluate.rs`: fails unless a TCP connect to `1.1.1.1:443` and to `9.9.9.9:443` each fails within 5 seconds, then runs `seawall model test --json` and `seawall model evaluate --runs 10 --json`, and appends the outputs, with the time and `model.toml`'s digest, to `--out`.
*   `tests/rangetest_tests.rs`: each check against canned `--json` outputs.
*   `README.md`.
*   `range/README.md` (Modify): the range steps `import` and `drafts`, the stub on the range host, the model files for the evaluation run, and how to remove the outbound route for the offline run.

#### 12. `crates/xtask/`

The build tool of the repository also has the commands of "Reproducible release builds". There is no second build program.

*   `src/cli.rs`: `cli-build` and `cli-check`, the check of the zig version, and the C compiler wrapper through which the build scripts run `zig cc`.
*   `src/files.rs`: `sums`, `compare` and the copy of the source that `cli-check` builds.
*   `tests/cc_wrapper.rs`: the C compiler wrapper as a build script starts it.
*   `README.md`: the commands, the flags and the variables that the build removes.

`scripts/check.sh` runs `cli-check` for the Linux amd64 target, and `.github/workflows/ci.yml` installs the pinned zig for it.

#### 13. Documents

*   `docs/model.md`: for the operator: what the statement says and `model.toml`. Not built yet: how to install `llama-server` and the model, the pinned runtime build and the model digest, the hardware of the default, the limits, and that a target name that is a common word refuses advisories that hold it, so rename the target. One part for each endpoint kind: the account settings to set and confirm, the request fields, the first-hop warning, the spend cap, the drop-in, the list of direct providers and the step that reads their terms again at each release, and links to the endpoint's terms read on the day of the hosted route's build. The smaller tier with its label.
*   `docs/evidence-schema.md` (Modify): version 4, the new kinds, states and line contents, the content fields, the content store, the audit export and `seawall evidence verify`.
*   `docs/threat-model.md` (Modify): the new rows.
*   `docs/agents.md` (Modify): the commands, the operations, the bounds of `check`. An agent never runs `check approve` or `check withdraw`. A draft's content and a model's output are untrusted input to the agent too.
*   `docs/install.md` (Modify): the content folder, an approver who approves drafts is also in `seawall-operators`, the model service, its user and the build line with no `--features`, the spend file and the hosted drop-in, the files to remove by hand.
*   `docs/dependencies.md` (Modify): the new crates, and the TLS crates of the hosted route.
*   `crates/README.md` (Modify): the new crates.
*   `docs/reproducible-builds.md`: the targets, the tools, the settings, how to rebuild a tag with `cli-build` and compare with `SHA256SUMS`, and what a different result means.

### Verification Plan

*   **Build**: `cargo build --workspace --locked`, and `cargo build -p modeld --features test-endpoints --locked --target-dir target/test-endpoints`.
*   **Unit and system tests**: `cargo test --workspace --locked`, and `cargo test -p modeld --features test-endpoints --locked`.
*   **Lint**: `cargo fmt --all --check`. `cargo clippy --workspace --all-targets --locked -- -D warnings`, and the same for `modeld` with `--features test-endpoints`. `cargo deny check`.
*   **Shell tests**: the changed `test_verify_chain.sh`, `test_packaging.sh` and `test_check_integration.sh`, run by `scripts/check.sh`, so CI and forks run them.
*   **Range tests**: `seawall-rangetest import` and `drafts` through `scripts/check-integration.sh`, each followed by `seawall evidence verify` on the range record.
*   **Release builds**: the step `cli-check` of `scripts/check.sh`, and `.github/workflows/release.yml` on a test tag.
*   **Hosted run**: the OpenRouter run, by hand, with a cap of 5 US dollars, its export published.
*   **Model run**: the evaluation run, by hand with `seawall-rangetest evaluate`, on a machine with one 80 GB GPU and on one with 16 GB of memory, each with its outbound route removed.

**What each part must show.**

*   **Check files approved by a person.** In CI: the evidence crate and `scripts/verify_chain.py` accept the `v` 4 sample and refuse each case of the version list. The OSV converter gives the expected triples and skips for each fixture. Rendering round-trips for every built-in package file. And on the range (`seawall-rangetest import`): the OSV import of `libde265` with `--map libde265=libde265-0`, approved by an approver, gives a `check --json` entry with check id `libde265-dsa` and state `finding` on each planted machine and `clean` on each other machine. An operator's approval gets `not_allowed`. A changed content file gives `check_digest_mismatch` in `skipped`, and no entry with that id. After `check withdraw libde265-dsa`, no entry with that id appears, and a new draft with that id gets `id_taken`. A `reversible` person's file cannot be approved.
*   **Model service, local route and stub.** In CI: `seawall model test` through the stub writes an `intent` and a `model_call` line whose digests match the stored files. Each stub fault mode gives its reason and state. The stub sees the path `/<mode>/v1/chat/completions`. The model service refuses a connection from a user other than `--gateway-user`, and refuses a local URL whose host is a name or a non-loopback address, whose path does not end in `/v1`, or whose file changed since `status`. A model file with another digest refuses the call. A body whose `model` or `max_tokens` differs gets `request_fields_invalid`. `seawall model statement` matches its fixture for `off`, `local` with the unit settings, and `local` without them. A `model_call` interrupted by a gateway stop gets `interrupted` at the next start. A gateway whose `--model-user` does not exist starts and logs one line. And by hand: one call to `llama-server` checks assumption A6.
*   **Model drafts and the evaluation set.** In CI: a stub draft of `libde265` is stored, valid, shown with its marks and not run by `check`. No stub request body holds a canary. Each filter reason refuses its fixture with no call, and a scope file with the target name `web` refuses an advisory that holds the word `web`. `seawall model evaluate --runs 2` against the stub, which answers the `libde265` fixture, writes 6 `model_call` lines and one `evaluation` line with `libde265` 2 of 2 accepted and `curl` and `sudo` 0 of 2. A `draft new` during an evaluation gets `busy` with a `refusal` line. And on the range (`seawall-rangetest drafts`): the stub draft of `libde265`, approved, gives a `check --json` entry with its id and state `finding` on each planted machine and `clean` on each other machine.
*   **Audit export.** In CI: `evidence export --audit` of a stub run passes `seawall evidence verify` run from the export folder with the copied binary, and an edited content file, a removed content file and an edited manifest entry each make it fail. A `--no-content` export passes. `python3 verify_chain.py --anchor` passes on the exported record. And for the release builds: in CI, `cli-check` passes for the Linux amd64 target, with two builds from two folders with different paths. On a test tag, `.github/workflows/release.yml` builds every target twice, every pair is equal byte for byte, the release holds the builds and `SHA256SUMS`, each build's `seawall --version` prints the tag, and `seawall evidence verify` from each build passes on one export, run on a Linux amd64, a Linux arm64 and a macOS arm64 runner. A rebuild by the steps of `docs/reproducible-builds.md` on the owner's machine gives the published checksum of its target.
*   **Hosted route.** In CI, with the model service built with `test-endpoints` and its override pointing every hosted kind at the stub: each of the four kinds sends exactly its request fields to `<url>/chat/completions`, and a body without them, or with another `max_tokens`, is refused with `request_fields_invalid`. The built-in URL of each kind gives the exact path `https://openrouter.ai/api/v1/chat/completions`, `https://inference-api.nousresearch.com/v1/chat/completions`, and each list entry's `<url>/chat/completions`. The override refuses a URL that is not `http` on a loopback address. A missing confirmation gives `privacy_not_confirmed`, a missing cap `no_spend_cap`, and a spend that leaves less than one call gives `spend_cap_reached` with no connection. A reply with `usage.cost` settles the reservation, rounded up to a whole micro-dollar, and a failed call keeps it. A spend file of the previous month counts as zero. Strict local mode refuses a `[hosted]` table and `--route hosted`. A model id outside the built-in list is refused, and the list of direct providers passes its test. No hosted body holds a canary, and the pseudonym map passes its builder test. The statement matches its fixture for each kind. And by hand, on the owner's machine: with a cap of 5 US dollars, `model test`, one `draft new` and `model evaluate --runs 1` on the hosted route through OpenRouter with `openai/gpt-oss-120b`, an allowlist of providers and `zdr_only_account` confirmed. Its audit export, prompts included, and its statement are published, so a reader sees the stored bodies, the responses and the settings they were sent under.
*   **Model evaluation and offline operation.** On a machine with one 80 GB GPU and its outbound route removed: `llama-server` with `gpt-oss-120b` answers `model test`, and `seawall model evaluate --runs 10` writes an `evaluation` line that meets the default bar: at least 9 of 10 runs accepted for each fixture, and no run with a fixed version that is marked `in_input` and differs from the answer. The three 8B models of "Choosing the model" are evaluated the same way on a machine with 16 GB of memory, and `docs/model.md` lists each that meets the option bar (8 of 10 for each fixture, no wrong version marked `in_input`) as a lower-quality option. `docs/model.md` records the rates, the lowest and highest per fixture, the resources used and the `evaluation` line of each model. Below the default bar, the model evaluation fails, and the owner chooses: another candidate by the rule of "Choosing the model", or model drafting removed from the release while the import stays.

**Why the default bar is 9 of 10.** The task reads three values that are in the prompt, and the output is held to a closed schema. The default is the open model with the highest broad scores in one table of one pipeline, and the reliability audit finds general capability the most stable signal. With that model, more than one miss in 10 readings of a short advisory is a fault to fix before release, not noise. The bar on wrong versions marked `in_input` stays at zero, since that is the error the approver is least likely to catch. The 8B option keeps the 8 of 10 bar and its label.

| Journey | Test | Where |
| --- | --- | --- |
| CUJ L1 | `seawall-rangetest import` | Range, CI |
| CUJ L2 | `seawall-rangetest import`, `crates/gateway/tests/gateway_tests.rs` | Range, CI |
| CUJ L3 | `crates/systemtests/tests/model_flow.rs` with the stub, `seawall-rangetest evaluate` with the model | CI, evaluation machine |
| CUJ L4 | `crates/systemtests/tests/model_flow.rs`, `seawall-rangetest drafts`, `seawall-rangetest evaluate` | CI, range, evaluation machine |
| CUJ L5 | `crates/systemtests/tests/model_flow.rs` | CI |
| CUJ L6 | `seawall-rangetest import` | Range, CI |
| CUJ L7 | `crates/systemtests/tests/audit_export.rs` | CI |
| CUJ L8 | `scripts/check.sh` on a fork's pull request | CI |
| CUJ L9 | `crates/systemtests/tests/model_flow.rs` hosted cases, the OpenRouter run | CI, owner's machine |
| CUJ L10 | `crates/modeld/tests/modeld_tests.rs`, `crates/systemtests/tests/model_flow.rs` | CI |

--------------------------------------------------------------------------------
