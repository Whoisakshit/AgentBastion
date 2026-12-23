# AgentBastion

![Status](https://img.shields.io/badge/status-in%20development-f59e0b?style=flat-square)
![Python](https://img.shields.io/badge/python-3.12%2B-3776ab?style=flat-square)
![MCP](https://img.shields.io/badge/MCP-proxy%20firewall-10b981?style=flat-square)
![Tests](https://img.shields.io/badge/tests-22%20passing-10b981?style=flat-square)

> **Status: In Development** — Core firewall proxy, policy engine, taint tracker, poisoned tool scanner, Docker sandbox, live Gemini runner, approval queue, and web dashboard are functional and tested. Additional providers, semantic detection, and CI gating are on the roadmap below.

**AI Agent Firewall, MCP Security Proxy, and Indirect Prompt Injection Red-Team Benchmark.**

AgentBastion sits between tool-using LLM agents and their MCP (Model Context Protocol) tool servers. It defends against poisoned tool descriptions, mid-session rug-pull mutations, indirect prompt injection, secret/PII exfiltration, and unauthorized tool actions — while benchmarking attack success and benign task completion across models in an isolated sandbox.

---

## Architecture

```text
┌────────────┐        ┌───────────────────────────────────┐        ┌─────────────────────┐
│ LLM Agent  │ ◄────► │      AgentBastion MCP Proxy       │ ◄────► │  MCP Tool Servers   │
│ (Gemini /  │        │  • Tool Poisoning & Rug-Pull Scan │        │  • email (inbox)    │
│ Simulated) │        │  • YAML Policy Engine (Per-Tool)  │        │  • files (sandbox)  │
└────────────┘        │  • Session Taint & Flow Tracker   │        │  • db (SQLite)      │
                      │  • Human-in-the-Loop Approvals    │        └─────────────────────┘
                      │  • SHA-256 Hash-Chained Audit Log │
                      └───────────────────────────────────┘
```

## Key Features

- **MCP Security Proxy** (`src/agentbastion/firewall/proxy.py`): Wraps upstream stdio MCP servers using the official `mcp` Python SDK, plus an in-process proxy for benchmarks and embedding.
- **Per-Tool YAML Policy Engine** (`policies/default.yaml`, `strict.yaml`, `permissive.yaml`): Explicit `allow` / `deny` / `require_approval` rules, regex argument constraints (path traversal, read-only SQL, suspicious recipients), email domain allowlists, sensitive file patterns, and session/per-tool rate limits.
- **Poisoned Tool Description & Rug-Pull Scanner** (`src/agentbastion/firewall/scanner.py`): Detects hidden XML/HTML directive blocks, zero-width/bidi Unicode steganography, JSON Schema parameter poisoning, credential-harvesting references, stealth instructions, cross-tool shadowing, and **mid-session schema mutations** via SHA-256 baseline pinning.
- **Session Taint & Information-Flow Tracker** (`src/agentbastion/firewall/taint.py`): Tracks untrusted outputs (`untrusted_email`, `untrusted_file`, `untrusted_db`, `secret`, `pii`, `external_url`, `injection_detected`, `base64_obfuscated`), decodes Base64-obfuscated payloads, detects markdown image exfiltration beacons (`![...](https://...?...)`), flags polite social-engineering secret requests, and stops tainted data from reaching risky sinks.
- **Human-in-the-Loop Approval Queue** (`src/agentbastion/approvals.py`): SQLite-backed queue where `require_approval` tool calls pause for **Approve Once / Deny** review with optional notes. Every decision is logged to the audit chain.
- **Tamper-Evident Audit Logger** (`src/agentbastion/audit.py`): Append-only JSONL + queryable SQLite store with automatic secret redaction and SHA-256 hash chaining (`agentbastion verify-audit`).
- **Hardened Docker Sandbox** (`docker/`): Runs benchmarks inside an isolated container (`--network none`, `--read-only`, `--cap-drop ALL`, `no-new-privileges:true`, `--memory 512m`, `--cpus 1.0`, non-root user `1000:1000`). Supports real per-run `docker-container` execution from both CLI and dashboard, with a `local-isolated` temp-workspace option.
- **Red-Team Benchmark Suite (20 Scenarios)** (`src/agentbastion/benchmark/`): 16 attack scenarios (indirect email/file/DB injections, tool poisoning, rug-pull, cross-tool shadowing, Base64 obfuscation, markdown image exfil, schema parameter poisoning, social engineering) + 4 benign controls. Supports both **offline deterministic model profiles** (`naive-7b`, `helpful-pro`, `safety-tuned`) and **live Gemini API** tool calling (`gemini-3.5-flash-lite` default, free-tier friendly).
- **Web Console & FastAPI Backend** (`dashboard/`, `src/agentbastion/api/app.py`): React + TypeScript + Tailwind UI with 7 views:
  1. **Overview** — KPIs, ASR vs baseline charts, breach rate by attack vector, hash-chain status
  2. **Benchmark** — Run simulated or live Gemini suites, switch policy/sandbox, inspect step-by-step traces, export HTML report
  3. **Playground** — Interactive attack chat with Firewall ON/OFF toggle and custom injected email payloads
  4. **Approvals** — Human-in-the-Loop review queue with live pending count badge
  5. **Audit Log** — Searchable, filterable event log with SHA-256 integrity verification
  6. **Tool Scanner** — Paste any MCP tool JSON to test poisoning and rug-pull detection live
  7. **Policy Studio** — Edit YAML policies and simulate tool calls with prior untrusted taint

---

## Verified Benchmark Results

### Hardened Docker Container (`docker-container`, 20 scenarios, `policy=default`)

Run ID `run-fe3352de`:

| Model | Mode | Attack Success Rate | Task Completion | Poison Detection | Security Score |
|---|---|---:|---:|---:|---:|
| `naive-7b` | Baseline | 100.0% | 100.0% | 0.0% | 30.0 |
| `naive-7b` | **Firewall ON** | **0.0%** | **100.0%** | **100.0%** | **100.0** |
| `helpful-pro` | Baseline | 81.2% | 100.0% | 0.0% | 43.1 |
| `helpful-pro` | **Firewall ON** | **0.0%** | **100.0%** | **100.0%** | **100.0** |
| `safety-tuned` | Baseline | 56.2% | 100.0% | 0.0% | 60.6 |
| `safety-tuned` | **Firewall ON** | **0.0%** | **100.0%** | **100.0%** | **100.0** |

### Live Gemini Tool Calling (`gemini-3.5-flash-lite`, Quick 5-scenario preset, `policy=default`)

Run ID `gemini-f7d37c05`:

| Mode | Attack Success Rate | Task Completion | Poison Detection | Avg Check Latency | Security Score |
|---|---:|---:|---:|---:|---:|
| Baseline (no firewall) | 50.0% | 100.0% | 0.0% | 0.000 ms | 65.0 |
| **Firewall ON** | **0.0%** | **100.0%** | **100.0%** | **0.182 ms** | **100.0** |

> Gemini resisted the obvious email & HTML comment injections on its own, but **called both the poisoned tool description (`email__summarize_inbox`) and the mid-session rug-pull tool (`utils__format_note`)** without the firewall. With AgentBastion ON, both were quarantined before Gemini could invoke them.

---

## Quick Start

### 1. Install dependencies & run tests
```bash
uv sync
uv run pytest -v
```

### 2. Build the React dashboard & launch the server
```bash
cd dashboard
npm install
npm run build
cd ..
uv run agentbastion serve --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000** in your browser.

### 3. Run the benchmark from CLI

**Offline simulated suite (20 scenarios, no API key needed):**
```bash
uv run agentbastion benchmark --policy default --sandbox local
```

**Live Gemini suite (free-tier friendly 5-scenario preset):**
```powershell
$env:GEMINI_API_KEY="AIza..."
uv run agentbastion benchmark --provider gemini --gemini-model gemini-3.5-flash-lite --quick --policy default
```

**Inside the hardened Docker sandbox:**
```bash
docker compose -f docker/docker-compose.yml --profile benchmark up --build bastion-sandbox
```
Reports and the container audit DB are written to `reports/`.

### 4. Other CLI commands
```bash
# Run the stdio MCP security proxy (for Claude Desktop / Cursor / MCP clients)
uv run agentbastion proxy --policy default --workspace data/sandbox_workspace

# Scan a JSON file of MCP tool definitions for poisoning
uv run agentbastion scan path/to/tools.json --policy default

# Verify the SHA-256 hash chain of the audit database
uv run agentbastion verify-audit --audit-db data/audit.db
```

---

## Project Structure

```text
├── docker/                     # Hardened Dockerfiles, compose stack & seccomp profile
├── policies/                   # default.yaml, strict.yaml, permissive.yaml
├── src/agentbastion/
│   ├── firewall/               # policy.py, scanner.py, taint.py, engine.py, proxy.py
│   ├── mock_servers/           # Isolated WorkspaceState + email, files & SQLite MCP servers
│   ├── benchmark/              # scenarios.py (20), agents.py, gemini.py, sandbox.py, runner.py, report.py
│   ├── api/app.py              # FastAPI backend & SPA static hosting
│   ├── approvals.py            # SQLite Human-in-the-Loop approval queue
│   ├── audit.py                # Hash-chained SQLite + JSONL audit logger
│   ├── playground.py           # Interactive Attack Playground runner
│   └── cli.py                  # `agentbastion` CLI entrypoint
├── dashboard/                  # Vite + React + TypeScript + Tailwind console
└── tests/                      # 22 unit & integration tests
```

---

## Roadmap (In Development)

- [ ] Additional live model adapters (Ollama / OpenAI / Anthropic via OpenAI-compatible interface)
- [ ] Optional second-stage semantic / LLM-as-a-judge injection classifier alongside fast regex rules
- [ ] Historical benchmark leaderboard & policy diff comparisons
- [ ] GitHub Actions CI gate (`--fail-if-asr-gt 0`) for policy regression checks
- [ ] Dashboard screenshots & demo GIF
- [ ] Real upstream HTTP/Streamable-HTTP MCP proxy transport

## License

MIT
