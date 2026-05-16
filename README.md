# 🎯 Pentit v2

**AI-powered offensive reconnaissance framework with autonomous decision-making.**

Pentit automates the early stages of a penetration test using an OODA-loop workflow engine. It chains together passive recon, active scanning, vulnerability analysis, and AI-driven exploit recommendation into a single pipeline.

---

## Architecture

```
CLI → Orchestrator → [Passive Recon | Active Scanning | Vuln Analysis] → AI Reasoning → Report
```

### Core Modules

| Module | Purpose | Key Files |
|---|---|---|
| **Recon (Passive)** | WHOIS, DNS records, subdomain enumeration | `recon/passive/` |
| **Recon (Active)** | Service probing, banner grabbing | `recon/active/` |
| **Scanning** | Port scanning, OS fingerprinting, service detection | `scanning/` |
| **Vuln Analysis** | CVE matching, web vuln checks, network vuln checks | `vulns/` |
| **AI Layer** | LLM-powered reasoning, prompt engineering, tool calling | `ai/` |
| **Reporting** | Markdown report generation with AI reasoning traces | `reports/` |

### AI Integration

- **`ai/reasoning_engine.py`** — OODA-loop decision engine that determines next actions based on scan results
- **`ai/prompt_engineering.py`** — Structured prompts for vulnerability analysis and exploit recommendation
- **`ai/providers.py`** — Supports OpenAI and Anthropic APIs
- **`ai/context_manager.py`** — Maintains state across multi-step recon sessions
- **`ai/tool_calling.py`** — LLM function-calling interface for autonomous tool selection

### Core Engine

- **`core/orchestrator.py`** — Main pipeline controller
- **`core/planner.py`** — Plans scan sequences based on target profile
- **`core/decision_engine.py`** — Decides whether to escalate, pivot, or report
- **`core/session_manager.py`** — Saves and resumes interrupted scan sessions
- **`core/memory.py`** — Persistent memory for cross-session learning

## Tech Stack

- **Language:** Python 3.11
- **Tools:** Nmap, WHOIS, DNS resolvers, custom cryptographic utilities
- **AI:** OpenAI / Anthropic APIs
- **Output:** Structured Markdown reports with CVE references and Metasploit module suggestions

## Installation

```bash
pip install -e .
pentit --help
```

> **Disclaimer:** Pentit is intended for authorized penetration testing and educational purposes only.
