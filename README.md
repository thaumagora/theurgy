# Theurgy

Theurgy is a repository-driven CVE remediation and patch orchestration system. 

Instead of treating vulnerability remediation as a series of ad-hoc scripts or manual operations, Theurgy tracks infrastructure hosts and vulnerabilities as structured records within an operational ledger. It orchestrates idempotent Ansible playbooks to deterministically heal infrastructure, maintaining a highly auditable, machine-readable history of every action taken.

## Operational Philosophy

The design goal of Theurgy is not merely "automation," but operational reproducibility, traceability, and deterministic infrastructure healing. 

- **Repository as a Ledger:** Your infrastructure state, known vulnerabilities, and remediation logs are all tracked as structured JSON/JSONL files within a dedicated project directory. It is a core design intent to keep this project directory under version control (e.g., Git). While Theurgy's internal logs record *when* a patch was applied or a host was added, version control provides another critical layer of auditing—tracking exactly when a specific Ansible playbook was introduced, or how its remediation strategy was modified over time.
- **Vulnerabilities as Modules:** Vulnerabilities are treated as reusable plugins. Each module defines its own detection, remediation, and verification logic via Ansible playbooks, completely detached from specific hardcoded hosts.
- **Separation of Concerns:** Detection, remediation, and verification are strictly separated into distinct operational phases.
- **Idempotency:** Remediation modules are designed to converge systems toward a desired secure state without causing unintended side effects upon repeated executions.
- **Auditability:** Every detection, patch, verification, and rollback is recorded in an append-only, machine-readable ledger.

## Project Structure

Theurgy is designed to strictly separate the CLI tool's source code from your operational data. When you initialize a new Theurgy project (using `theurgy init`), the CLI scaffolds a dedicated operational workspace with the following directory structure:

- `.theurgy/` - Internal tool cache (e.g., temporary Ansible inventories generated at runtime).
- `hosts/` - The canonical database of your managed infrastructure targets. Each host gets its own subdirectory containing identity data (`details.json`), current patch status (`patch-state.json`), and an append-only historical log (`patch-log.jsonl`).
- `vulnerabilities/` - Remediation modules for specific vulnerabilities (identified internally, not strictly by CVE). Contains metadata (`details.json`), human notes (`notes.md`), and the isolated Ansible playbooks (`detect.yml`, `remediate.yml`, `verify.yml`, `rollback.yml`).
- `inventory/` - Directory for auxiliary static or dynamic inventory configurations.
- `state/` - Global, aggregate JSON state files compiled from individual host records.
- `logs/` - The global, append-only JSONL remediation ledger detailing every action across all hosts.
- `reports/` - Machine-generated, human-readable markdown reports detailing vulnerability coverage, timelines, and missing remediations.

## OpenSSH & Connection Management

Theurgy natively relies on OpenSSH for both target discovery (via Go's `exec`) and playbook execution (via Ansible). This means you do not necessarily need to configure explicit ports, private keys, or IPs in Theurgy if you already manage them via your system's `~/.ssh/config`. 

When configuring hosts, leaving the explicit SSH fields (`SSH Port` and `SSH Key Path`) blank allows Theurgy to gracefully fall back on the "magic" of your underlying OS configurations. For example, passing `debian@koba` will simply ask OpenSSH to connect to `koba`, correctly inheriting any proxy jumps, port mappings, or key specifications you have set up for that alias. 

If you require explicit overrides or prefer not to rely on system configurations, you can provide explicit connection details during the interactive `theurgy host --new` setup phase.

## Features

- **Project Initialization:** The `theurgy init --project-dir <path>` command idempotently scaffolds a fresh operational environment and initializes a new git repository to begin tracking your ledger.
- **Interactive Scaffolding:** Safely seed new records without manually writing JSON. The CLI handles sanitization and deterministic file generation for you:
  - `theurgy host --new`
  - `theurgy vulnerability --new` (alias `vuln`)
- **Global Validation:** The CLI strictly enforces safety mechanisms, guaranteeing operational commands are only executed against valid, initialized Theurgy project directories.

## Installation & Building

Theurgy is built in Go and utilizes the Cobra CLI framework.

```bash
# Clone the repository
git clone https://github.com/thaumagora/theurgy.git
cd theurgy

# Build the CLI
go build -o theurgy ./cmd/theurgy

# Initialize a new operational project
./theurgy init --project-dir ~/my-operational-ledger
```
