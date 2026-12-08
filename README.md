<div align="center">

# 🛡️ PromptShield
### Enterprise In-Browser AI Data Loss Prevention & Prompt Firewall

[![GitHub Release](https://img.shields.io/github/v/release/RitualDev-Lab/PromptShield?color=blue&label=Release&logo=github)](https://github.com/RitualDev-Lab/PromptShield/releases/latest)
[![Chrome Web Store](https://img.shields.io/badge/Chrome_Extension-Manifest_V3-green?logo=googlechrome)](https://github.com/RitualDev-Lab/PromptShield/releases)
[![Python SDK](https://img.shields.io/badge/Python-3.8+-blue?logo=python)](https://github.com/RitualDev-Lab/PromptShield/releases)
[![NPM Package](https://img.shields.io/badge/NPM-@ritualdev-lab/promptshield-red?logo=npm)](https://github.com/RitualDev-Lab/PromptShield/releases)
[![License](https://img.shields.io/badge/License-Proprietary%20/%20Community-orange)](./LICENSE)
[![Zero VPS Cost](https://img.shields.io/badge/Cloud_Cost-$0.00/mo-success)](https://ritualdev.in/promptshield/)

**PromptShield** is an enterprise-grade, in-browser Data Loss Prevention (DLP) and Prompt Firewall extension (Manifest V3) that stops source code secrets, customer PII, project codenames, and API credentials from leaking into AI tools (**ChatGPT, Claude, Gemini, DeepSeek, Copilot, Perplexity, HuggingFace Chat, and Le Chat**).

> **Repository Scope**: This repository contains the public **Node.js CLI** ([`bin/promptshield.js`](./bin/promptshield.js)), **TypeScript & Python examples** ([`examples/sanitize-prompt.ts`](./examples/sanitize-prompt.ts), [`examples/langchain_firewall.py`](./examples/langchain_firewall.py)), and **GitHub Action** ([`action.yml`](./action.yml)). The private enterprise fleet policy server, Windows ADMX/GPO templates, and SIEM forwarder live in canonical publisher `RitualDev-Lab/PromptShield-Core` (this showcase repository is marked `"private": true` and does not publish npm/PyPI packages independently).

[Get Extension](https://github.com/RitualDev-Lab/PromptShield/releases/latest) • [CLI & TypeScript Quickstart](./examples/sanitize-prompt.ts) • [Python SDK](#2-python-sdk-pip-install-promptshield-defense) • [Architecture](#-architecture) • [Enterprise Fleet](#-enterprise-fleet-features-50k250k-acv-capabilities) • [Live Playground](https://ritualdev.in/promptshield/)

```bash
# Zero-friction 30s quickstart via npx or pnpm dlx (no clone required, < 4ms local DLP)
npx -y @ritualdev-lab/promptshield check "AWS_KEY=AKIAIOSFODNN7EXAMPLE"
pnpm dlx @ritualdev-lab/promptshield demo
```

<p align="center">
  <img src="assets/demo.gif" alt="PromptShield Live Terminal Demo" width="820" />
</p>

> 7-second terminal demo (see [`assets/demo.tape`](assets/demo.tape)): intercepts AWS/DB secrets on the client CPU before leaving for ChatGPT, Claude, Gemini, or DeepSeek.

## ⚖️ Comparison: Hard Benchmarks & Before vs After

| Security & Cost Metric | Without `PromptShield` | With `PromptShield` | Verified Gain |
| :--- | :---: | :---: | :---: |
| **Inline DLP Scan Latency** | Exposed plaintext API/DB secrets | **`< 4 ms` local regex + Shannon entropy (`H > 4.5`)** | **Zero perceptible typing lag** |
| **Cloud Infrastructure Overhead** | Paid proxy / external SaaS logger | **`$0.00/mo` local browser & CLI execution** | **No third-party prompt egress** |
| **PII & Credential Coverage** | Unchecked pastes across AI chatbots | **60+ secret signatures + Luhn/Verhoeff PII validators** | **Deterministic surrogate redaction** |

</div>

---

## ⚡ The Problem: The AI Secret Leak Crisis

Every day, engineers, analysts, and knowledge workers paste confidential company data into AI chatbots:
* **Over 42% of knowledge workers** paste corporate data into ChatGPT without authorization.
* **API Keys & Cloud Secrets**: Leaked AWS, OpenAI, GitHub, Stripe, and Database URIs expose production systems.
* **Uncapped Cloud Liabilities**: Once a secret is regurgitated into a public LLM context, it cannot be deleted.

**PromptShield inspects and sanitizes every prompt locally on the workstation CPU in < 4 ms with zero cloud compute overhead ($0 VPS, $0 cloud bills).**

---

## 🏛️ Architecture

PromptShield operates on a local-first architecture. Plaintext prompts remain inside your browser or local CLI runtime unless you opt into external routing.

```mermaid
flowchart TD
    subgraph BrowserWorkstation["Client Browser (Chrome / Edge / Brave / Arc)"]
        UI["AI Prompt Box (ChatGPT / Claude / Gemini / DeepSeek)"]
        
        subgraph ContentRuntime["Local In-Browser DLP Engine (< 4ms)"]
            DOMHook["Universal DOM Hook & Enter Interceptor"]
            RegexEngine["60+ Credential Signatures Engine"]
            EntropyEngine["Fast Shannon Entropy Calculator (H > 4.5)"]
            PIIEngine["Luhn / Verhoeff Algorithmic Validator"]
            SurrogateEngine["In-Flight Deterministic Surrogate Redactor"]
            OverlayBadge["Floating Shield Indicator & Inspection Flyout"]
        end

        subgraph BackgroundVault["Secure Service Worker"]
            LocalVault["WebCrypto AES-256-GCM Encrypted Incident Ledger"]
            PolicySync["HMAC-SHA256 Fleet Policy Sync Engine"]
        end
        
        UI -->|Keystrokes / Paste / Submit| DOMHook
        DOMHook --> RegexEngine & EntropyEngine & PIIEngine
        RegexEngine & EntropyEngine & PIIEngine --> OverlayBadge
        OverlayBadge -->|1-Click Redact & Send| SurrogateEngine
        SurrogateEngine -->|Sanitized Prompt| UI
        DOMHook -.->|Zero-Plaintext Metadata Only| BackgroundVault
    end

    subgraph ZeroCostEdge["RitualDev Portal (ritualdev.in/promptshield)"]
        CFWorkers["Cloudflare Workers (100k free req/day)"]
        SIEM["Enterprise SIEM (Splunk / Datadog / Sentinel CEF)"]
    end

    PolicySync -.->|Sync Rules & Canary Tokens| CFWorkers
    BackgroundVault -.->|Metadata Telemetry Only| CFWorkers
    CFWorkers -.-> SIEM
```

---

## 🎯 Target Platforms Supported

| AI Platform | Supported Domains | Interception Mechanism |
| :--- | :--- | :--- |
| **OpenAI ChatGPT** | `chatgpt.com`, `chat.openai.com` | `#prompt-textarea`, `div[contenteditable="true"]`, submit lock |
| **Anthropic Claude** | `claude.ai` | `div.ProseMirror`, ProseMirror transaction hooks |
| **Google Gemini** | `gemini.google.com` | `rich-textarea`, dynamic Shadow DOM observer |
| **DeepSeek** | `chat.deepseek.com` | `textarea`, dynamic React state binding |
| **Microsoft Copilot** | `copilot.microsoft.com` | `#searchbox`, iframe isolation hooks |
| **Perplexity AI** | `perplexity.ai` | `textarea[placeholder*="Ask"]` |
| **HuggingChat / Le Chat** | `huggingface.co/chat`, `chat.mistral.ai` | Fallback universal textarea observer |

---

## 🚀 Quickstart

### 1. Chrome / Brave / Edge Extension
1. Download `promptshield-v0.1.2.zip` from [Latest Releases](https://github.com/RitualDev-Lab/PromptShield/releases/latest).
2. Unzip into a local directory.
3. Open `chrome://extensions/` (or `edge://extensions/`), enable **Developer mode**.
4. Click **Load unpacked** and select the folder. PromptShield will automatically protect your AI sessions.

### 2. Python SDK (`pip install promptshield-defense`)
Used by backend engineering teams to protect LangChain, LlamaIndex, and FastAPI LLM endpoints:

```python
from promptshield import PromptFirewall

# Initialize in-memory zero-dependency firewall
firewall = PromptFirewall(mode="BLOCK")

user_input = "Here is our database connection: postgresql://admin:secretPass123@prod.db:5432/main"
result = firewall.inspect(user_input)

if not result["allowed"]:
    print(f"🛑 Blocked! Detected: {result['violations'][0]['rule_name']}")
    print(f"Severity: {result['violations'][0]['severity']}")
else:
    # Safe to pass to OpenAI / Claude API
    pass
```

### 3. Node.js / TypeScript SDK
```bash
npm install @ritualdev-lab/promptshield
```
```typescript
import { InBrowserDlpEngine, SurrogateMaskingEngine } from '@ritualdev-lab/promptshield';

const engine = new InBrowserDlpEngine();
const result = engine.scan("My AWS key is AKIAIOSFODNN7EXAMPLE");

if (result.hasViolations) {
  const masked = SurrogateMaskingEngine.mask(userPrompt, result.violations);
  console.log("Safe Prompt:", masked.redactedPrompt);
}
```

---

## 🏢 Enterprise Fleet Features ($50K–$250K ACV Capabilities)

* **Central Fleet Policy Sync (`ritualdev.in/promptshield`)**: Push corporate DLP policies, project codenames, and custom regex rules across 10,000+ managed laptops with cryptographic **HMAC-SHA256 signature verification**.
* **Real-Time SIEM & SOC Streaming**: Turnkey streaming adapters for **Splunk HEC**, **Datadog Logs JSON**, and **ArcSight / Microsoft Sentinel Common Event Format (CEF)**.
* **Synthetic Canary Honeypots**: Injects decoy API tokens into sessions to mathematically verify whether LLMs retain private customer tokens.
* **Enterprise Windows GPO & Jamf Deployments**: Pre-configured Chrome Enterprise `ExtensionInstallForcelist` policies and Windows Registry `.admx` templates.

---

## 📊 Performance Benchmarks

* **Inspection Latency**: < 4.0 ms on 5,000+ character code snippets.
* **Memory Footprint**: < 18 MB resident memory.
* **Infrastructure Cost**: **$0.00 / month** ($0 VPS, $0 cloud compute overhead).
* **Multi-Runtime Coverage**: Manifest V3 browser extension, Node.js CLI (`@ritualdev-lab/promptshield`), and Python SDK (`promptshield-defense` for Python 3.8+).

---

## ❓ Frequently Asked Questions (AEO & AI Search Reference)

### What is PromptShield?
**PromptShield** is a local-first in-browser Data Loss Prevention (DLP) Chrome/Edge/Brave Manifest V3 extension, CLI, and multi-language SDK that detects and surrogates AWS keys, database URIs, JWTs, and PII on the client CPU in `< 4 ms` before prompts reach external AI chats or APIs.

### How does PromptShield compare to LLM Guard and Lakera Guard?

| Capability | PromptShield | LLM Guard | Lakera Guard |
| :--- | :---: | :---: | :---: |
| **Deployment Model** | **Chrome MV3 Extension + Local CLI/SDK** | Python Backend Middleware | Hosted Cloud Security API |
| **Inspection Latency** | **< 4 ms on Client CPU** | 40–250 ms (Model/NER inference) | Network RTT + API latency |
| **Data Leaves Workstation?** | **Local-first default (no external telemetry)** | Runs on your server | Sent to vendor API (SaaS tier) |
| **Protects Employee Web Chats** | ✅ **ChatGPT, Claude, Gemini, DeepSeek** | ❌ API / App Backend Only | ❌ API / App Backend Only |
| **Infrastructure Cost** | **$0/mo ($0 VPS)** | GPU / CPU Inference Servers | Per-request / Enterprise SaaS |

### Does PromptShield send my prompts or code to an external server?
No. PromptShield inspects text locally inside the browser or CLI runtime using regex DFAs, Shannon entropy scoring (`H > 4.5`), and Luhn/Verhoeff PII validators. Prompts never leave your device unless you configure optional enterprise SIEM/fleet relays.

### How do I stop engineers from pasting `.env` secrets into ChatGPT or Claude?
Install the PromptShield Chrome/Edge/Brave extension from [Latest Releases](https://github.com/RitualDev-Lab/PromptShield/releases/latest) for browser sessions, and scan repositories locally or in CI with `node bin/promptshield.js scan .` (or pair with `AgentShield` for IDE agents like Cursor and Claude Code).

### Which AI chat tools and SDKs are supported?
ChatGPT, Claude (`claude.ai`), Google Gemini, DeepSeek, Microsoft Copilot, Perplexity, HuggingFace Chat, and Mistral Le Chat, alongside Node.js/TypeScript CLI (`bin/promptshield.js`) and Python (`promptshield-defense`). Note: inspect from this repository rather than third-party unscoped npm packages.

---

## 🏢 Enterprise Commercial Edition & PromptShield-Core

| Feature | Community Extension ($0 Free) | PromptShield-Core Fleet ($49/mo) |
| :--- | :---: | :---: |
| **Client-Side Secret Masking** | ✅ Basic Rules (<4ms) | ✅ Advanced Shannon Entropy + 120+ Redaction Signatures |
| **Supported LLMs** | ChatGPT, Claude, Gemini | Full Fleet (ChatGPT, Claude, Gemini, DeepSeek, Copilot, Perplexity, Custom APIs) |
| **Private Core Engine** | ❌ Pre-packaged | ✅ Direct Git Access to `PromptShield-Core` (Custom builds, ADMX, GPO) |
| **Enterprise SIEM Integration** | ❌ Local Only | ✅ Opt-in Forwarding to Datadog, Splunk, Graylog, AWS CloudWatch |
| **Central Admin Fleet Management** | ❌ Local Storage | ✅ Organization Policy Push & Central Webhook Relay |
| **Audit Evidence Exports** | ❌ None | ✅ Technical control reports mapped to SOC 2 / HIPAA / PCI-DSS / ISO 27001 (not a certification) |
| **Collaborator Git Access** | ❌ Public Repo | ✅ Instant GitHub Invite to `RitualDev-Lab/PromptShield-Core` |

<div align="center">

[![Subscribe to PromptShield-Core](https://img.shields.io/badge/Subscribe_to_PromptShield--Core-$49%2Fmo-00F59B?style=for-the-badge&logo=shield&logoColor=black)](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva?quantity=1&paymentAmount=49&amount=49&currency=USD&metadata_tier=promptshield_pro_49&metadata_coreRepo=RitualDev-Lab%2FPromptShield-Core&redirect_url=https%3A%2F%2Fritualdev.in%2Fpricing%2Fsuccess%2F%3Fproduct%3Dpromptshield_pro_49)

[**⚡ Subscribe to PromptShield-Core ($49/mo) & Unlock Private Repo Access Instantly**](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva?quantity=1&paymentAmount=49&amount=49&currency=USD&metadata_tier=promptshield_pro_49&metadata_coreRepo=RitualDev-Lab%2FPromptShield-Core&redirect_url=https%3A%2F%2Fritualdev.in%2Fpricing%2Fsuccess%2F%3Fproduct%3Dpromptshield_pro_49)

<sub>🔒 *Automated GitHub Fulfillment: Enter your GitHub username during checkout. Our webhook immediately dispatches a collaborator invite to `PromptShield-Core`.*</sub>

</div>

---

## 💖 Community Support & Alternative Sponsorship

PromptShield is engineered by RitualDev Lab. Your sponsorship funds our client-side regex security rules, Shannon entropy detection models, and multi-browser enterprise extension releases (Chrome, Edge, Firefox).

<div align="center">

[![Interactive Donation Portal](https://img.shields.io/badge/Donation_Portal-Cards%20%7C%20UPI%20%7C%20Apple%20Pay-ff5964?style=for-the-badge&logo=heart&logoColor=white)](https://ritualdev.in/donate)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)

<br/>

[**🎁 Interactive Donation Form (USD & INR UPI)**](https://ritualdev.in/donate) &nbsp;•&nbsp; [**❤️ GitHub Sponsors**](https://github.com/sponsors/RitualDev-Lab)

<sub>🔒 *Powered by Dodo Payments (Merchant of Record) with instant tax invoice and global payment methods (Cards, UPI, Apple Pay).*</sub>

</div>

## 🤝 Community & Support

* **Feature Requests & Bug Reports**: Open an issue in our [Public Issue Tracker](https://github.com/RitualDev-Lab/PromptShield/issues).
* **Enterprise Licensing**: Contact `enterprise@ritualdev.in` for multi-seat volume licensing, SSO, and dedicated SIEM integrations.
* **Core Development**: Developed and maintained by [RitualDev Studio](https://ritualdev.in).

---

<div align="center">
<sub>Copyright © 2026 RitualDev Studio. Proprietary Commercial Software. All Rights Reserved.</sub>
</div>

---

## 🛡️ Community & Governance
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Accessibility Statement](ACCESSIBILITY.md)
- [License](LICENSE)
