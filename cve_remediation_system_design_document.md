# Theurgy

## CVE Remediation Ledger & Orchestration System

## Purpose

This project is a repository-driven CVE remediation and patch orchestration system.

The system is intended to:

- Track infrastructure hosts as structured records
- Track vulnerabilities as structured remediation modules
- Perform deterministic remediation using Ansible
- Maintain auditable remediation history
- Generate machine-readable and human-readable state reports
- Provide operational consistency across infrastructure environments
- Preserve institutional remediation knowledge over time

The design goal is not merely "automation," but operational reproducibility, traceability, and deterministic infrastructure healing.

---

# Core Concepts

## Host

A managed infrastructure target.

Examples:

- AWS EC2 instance
- On-prem Linux server
- VM
- Bare metal host
- Development server
- Staging node

Each host contains:

- Identity information
- Connectivity information
- Infrastructure metadata
- Patch/remediation state
- Historical remediation log

---

## Vulnerability Module

A self-contained remediation package for a specific vulnerability or remediation campaign.

A vulnerability module is identified internally by its own unique `vulnerability_id`, not by CVE identifiers.

While many vulnerabilities will have associated CVE identifiers, some vulnerabilities may:

- Not yet have an assigned CVE
- Never receive a CVE
- Represent operational remediation campaigns rather than a single CVE
- Represent multiple related CVEs remediated through the same actions

Because of this:

- CVEs are metadata, not primary identifiers
- The system must not require a CVE to track a vulnerability
- A vulnerability may reference zero, one, or many CVE identifiers

Each vulnerability module contains:

- Metadata
- Detection logic
- Remediation logic
- Verification logic
- Optional rollback logic
- Human notes/documentation

The system treats vulnerabilities as reusable remediation plugins.

A vulnerability module must NOT hardcode target hosts.

Modules operate against inventory provided externally.

---

## Source of Truth

The repository itself acts as the operational ledger.

The primary source of truth consists of:

- Host records
- Vulnerability records
- Host patch state
- Append-only remediation logs

Generated reports and aggregate state files must be reproducible from these primary records.

Generated artifacts must never become the canonical source of truth.

---

# Repository Structure Example

```text
theurgy/
  hosts/
    web-01/
      details.json
      patch-state.json
      patch-log.jsonl

    db-01/
      details.json
      patch-state.json
      patch-log.jsonl

  vulnerabilities/
    dirtyfrag/
      details.json
      detect.yml
      remediate.yml
      verify.yml
      rollback.yml
      notes.md

    openssl-rce-2026/
      details.json
      detect.yml
      remediate.yml
      verify.yml

  inventory/
    inventory.ini

  cli-src/
    go.mod
    go.sum
    cmd/
      thurible/
        main.go
    internal/
      hosts/
      vulnerabilities/
      state/
      logs/
      ansible/
      reports/
      inventory/

  reports/
    hosts/
    vulnerabilities/
    global-status.md

  state/
    global-state.json

  logs/
    global-log.jsonl
```

---

# Primary System Questions

The first implementation must focus on answering these questions.

## Host Questions

The system must answer:

- What hosts do we have?
- For each host, where is it located?
- For each host, how do we access it?
- For each host, what operating system is it running?

Host data comes from `hosts/<host_id>/details.json`.

---

## Vulnerability Questions

The system must answer:

- What vulnerabilities are we tracking?
- Which CVEs or advisories are associated with each vulnerability?
- What detection, remediation, and verification logic exists for each vulnerability?

Vulnerability data comes from `vulnerabilities/<vulnerability_id>/details.json`.

---

## Global Patch Status Questions

For a given vulnerability, the system must answer:

- How many known hosts are patched?
- How many known hosts still need to be patched?
- Which hosts are patched?
- Which hosts are not patched?
- Which hosts are unknown, unsupported, deferred, or failed?

This information is derived from host patch state records.

---

## Per-Host Patch Status Questions

For a given host, the system must answer:

- Which tracked vulnerabilities are patched?
- Which tracked vulnerabilities are not patched?
- Which tracked vulnerabilities are unknown or not applicable?
- For patched vulnerabilities, when were they patched?
- For verified vulnerabilities, when were they verified?

This information is derived from `hosts/<host_id>/patch-state.json`.

---

# Primary System Actions

The first implementation must support these actions.

## Check Host Patch Status

The system must be able to check whether a host has been patched for a given vulnerability.

This action should run the vulnerability module's detection logic.

Expected command shape:

```text
thurible detect <vulnerability_id> --host <host_id>
```

---

## Apply Patch To Host

The system must be able to apply a remediation or mitigation to a given host for a given vulnerability.

This action should run the vulnerability module's remediation logic.

Expected command shape:

```text
thurible remediate <vulnerability_id> --host <host_id>
```

---

## Verify Patch On Host

The system must be able to verify that a patch or mitigation was successfully applied.

This action should run the vulnerability module's verification logic.

Expected command shape:

```text
thurible verify <vulnerability_id> --host <host_id>
```

---

## Record Machine-Readable Actions

Every detection, remediation, verification, and rollback action must be recorded as machine-readable JSONL.

Records should be appended to:

- The host-specific log: `hosts/<host_id>/patch-log.jsonl`
- The global log: `logs/global-log.jsonl`

---

## Render Human-Readable Reports

The system must be able to render machine-readable records into markdown reports.

Expected command shape:

```text
thurible report
```

Reports should include:

- Host inventory report
- Vulnerability inventory report
- Global vulnerability status report
- Per-host patch status reports
- Per-vulnerability patch coverage reports

---

# Design Principles

## Deterministic Operations

All remediation actions must be deterministic and reproducible.

The same remediation module executed against the same host state should produce the same result.

---

## Idempotency

Repeated execution of remediation playbooks should not produce unintended side effects.

Remediation modules should converge systems toward a desired state.

---

## Separation of Concerns

Detection, remediation, and verification are separate operational phases.

Example:

- `detect.yml`

  - Inspects state only
  - Makes no modifications

- `remediate.yml`

  - Applies changes
  - Performs mitigation/patching

- `verify.yml`

  - Proves remediation succeeded
  - Validates final state

- `rollback.yml`

  - Optional rollback procedures

---

## Auditability

All remediation actions must be recorded.

Logs should be append-only.

Operational history must remain reconstructable.

---

## Machine Readability

Primary records should be JSON or JSONL.

Generated markdown reports are secondary artifacts.

---

## Human Readability

The system must support human operators.

Scripts should render:

- Global remediation reports
- Host remediation reports
- Vulnerability remediation reports
- Outstanding remediation summaries

---

# Host Model

Example `details.json`:

```json
{
  "host_id": "web-01",
  "hostname": "web-01.internal.example.com",
  "address": "10.0.4.21",
  "platform": "linux",
  "os_family": "debian",
  "os_version": "12",
  "environment": "production",
  "infrastructure_context": {
    "type": "aws",
    "account": "production",
    "region": "us-east-2"
  },
  "access": {
    "ansible_user": "deploy",
    "become_method": "sudo",
    "requires_become_password": true
  },
  "tags": [
    "web",
    "customer-facing"
  ]
}
```

---

# Host Patch State

Example `patch-state.json`:

```json
{
  "host_id": "web-01",
  "vulnerabilities": {
    "dirtyfrag": {
      "state": "verified",
      "first_detected_at": "2026-05-16T15:02:00Z",
      "patched_at": "2026-05-16T15:10:00Z",
      "verified_at": "2026-05-16T15:12:00Z",
      "last_checked_at": "2026-05-16T15:12:00Z"
    }
  }
}
```

---

# Vulnerability Identification

Vulnerabilities are internally identified by `vulnerability_id`.

Example:

```text
copyfail
openssl-rce-2026
apache-http2-rce
```

CVE identifiers are supplemental metadata.

Multiple CVEs may map to the same vulnerability module when:

- The same remediation addresses multiple CVEs
- Multiple related CVEs affect the same subsystem
- Vendors publish related advisories under separate identifiers
- A remediation campaign intentionally groups related issues together

Theurgy must support:

- Vulnerabilities with no CVE identifiers
- Vulnerabilities with a single CVE identifier
- Vulnerabilities with multiple CVE identifiers

---

# Vulnerability Model

Example `details.json`:

```json
{
  "vulnerability_id": "dirtyfrag",
  "title": "DirtyFrag AF_ALG kernel vulnerability",
  "status": "active",
  "severity": "high",
  "cves": [
    "CVE-2026-31431"
  ],
  "affected_platforms": [
    "linux"
  ],
  "references": [
    {
      "label": "NVD",
      "url": "https://example.com"
    }
  ],
  "mitigation_strategy": {
    "summary": "Disable vulnerable module until patched kernel is deployed.",
    "requires_reboot": false,
    "rollback_available": true
  }
}
```

---

# Logging Model

Logs should use JSONL format.

Example:

```jsonl
{"timestamp":"2026-05-16T15:02:00Z","host":"web-01","vulnerability":"dirtyfrag","action":"detected"}
{"timestamp":"2026-05-16T15:10:00Z","host":"web-01","vulnerability":"dirtyfrag","action":"remediated"}
{"timestamp":"2026-05-16T15:12:00Z","host":"web-01","vulnerability":"dirtyfrag","action":"verified"}
```

This format is preferred because:

- Append-only operations are simple
- Git diffs remain readable
- Log ingestion is straightforward
- Partial corruption risk is reduced

---

# Ansible Architecture

## Detection

Detection playbooks:

- Must not modify system state
- Must gather evidence
- Must determine vulnerability status
- Must emit structured output

Detection should support:

- Vulnerable
- Not vulnerable
- Unsupported
- Unknown

---

## Remediation

Remediation playbooks:

- Apply mitigation or patching
- May require privilege escalation
- Must aim for idempotent convergence
- Must avoid unnecessary changes

---

## Verification

Verification playbooks:

- Validate successful remediation
- Confirm operational state
- Produce structured evidence

Verification is distinct from remediation.

---

## Rollback

Rollback playbooks are optional.

Some vulnerabilities may not support rollback safely.

---

# Ansible Inventory

In Ansible, an inventory is the list of target machines Ansible can connect to.

For this project, inventory answers the question:

> When running this playbook, what host or hosts should Ansible connect to, and what SSH settings should it use?

Example Ansible inventory:

```ini
[targets]
web-01 ansible_host=10.0.4.21 ansible_user=deploy ansible_become=true ansible_become_method=sudo
```

The inventory is not the canonical host database.

The canonical host data lives in:

```text
hosts/<host_id>/details.json
```

The Go CLI should generate a temporary Ansible inventory from host records when running detection, remediation, or verification.

Vulnerability modules must not hardcode inventory or hostnames.

Example orchestration flow:

```text
load host metadata
↓
generate temporary Ansible inventory
↓
run vulnerability playbook against that inventory
↓
capture results
↓
append JSONL action records
↓
update host patch state
↓
render reports when requested
```

---

# Reporting

The system should generate markdown reports.

Examples:

- Global vulnerability status
- Hosts missing remediation
- Vulnerability deployment coverage
- Remediation timelines
- Historical remediation activity

Reports should be reproducible.

---

# Initial Technical Direction

## Required Stack

- Go
- Ansible
- JSON
- JSONL
- Markdown report generation

The main application should be a Go CLI named `thurible`.

The overall remediation system and repository is named `Theurgy`.

All Go source code must live under `cli-src/`.

The built executable binary must be placed at the repository root as `./thurible`.

Go is preferred because this project should produce a durable operational binary with minimal runtime dependencies.

The Go CLI is responsible for:

- Reading host records
- Reading vulnerability records
- Generating temporary Ansible inventory
- Running Ansible playbooks
- Capturing command results
- Appending JSONL log records
- Updating host patch state
- Rendering markdown reports

Ansible is responsible for:

- Connecting to hosts over SSH
- Performing detection
- Performing remediation
- Performing verification
- Performing rollback when supported

---

# Operational Philosophy

This project is intended to function as:

- A remediation ledger
- An operational knowledge base
- A deterministic infrastructure healing framework
- A reusable remediation library
- A machine-readable operational audit system

The system should favor:

- Simplicity
- Explicitness
- Traceability
- Reproducibility
- Operational clarity
- Human comprehensibility

