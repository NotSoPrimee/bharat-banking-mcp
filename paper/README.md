# arXiv Preprint Package (`paper/`)

This directory contains the LaTeX manuscript, bibliography, compiled PDF, arXiv upload archive, and reproducible benchmark script for **Bharat Banking MCP**.

## Contents

- `main.tex` -- Two-column LaTeX manuscript (uses standard TeX Live packages and native TikZ vector graphics; zero external image dependencies).
- `references.bib` -- BibTeX bibliography.
- `main.bbl` -- Pre-compiled bibliography required by arXiv's AutoTeX engine.
- `bharat_banking_mcp_preprint.pdf` -- Compiled PDF for review before submission.
- `arxiv_submission.tar.gz` -- Ready-to-upload arXiv source archive (`main.tex` + `main.bbl`).
- `experiments/run_benchmarks.py` & `experiments/benchmark_results.json` -- Reproducible script generating all latency, PII redaction, and prompt-injection numbers reported in Tables 2 and 3.

## Before Uploading to arXiv

1. **Update your author block in `main.tex` (lines 42--47):**
   Replace the placeholder `\author{Harsh ...}` block with your full first and last name, affiliation (or `Independent Researcher`), and email address (arXiv requires full author names rather than single-word handles).
2. **Re-pack `arxiv_submission.tar.gz` after editing `main.tex`:**
   ```powershell
   tar -czf arxiv_submission.tar.gz main.tex main.bbl
   ```
   *(If you add or reorder `\cite{...}` entries, recompile once with `pdflatex` + `bibtex` or `tectonic --keep-intermediates main.tex` so `main.bbl` stays in sync.)*

## Step-by-Step arXiv Submission Checklist

1. **Account & Endorsement:**
   - Sign in at https://arxiv.org/submit.
   - Note: First-time submitters to `cs.CR` who do not hold an institutional academic email may be prompted for a one-click endorsement from an existing arXiv author in `cs.CR` or `cs.SE`.
2. **Start New Submission:**
   - **Primary Archive / Subject Class:** `Computer Science` -> **`cs.CR` (Cryptography and Security)**
   - **Recommended Cross-Lists:** **`cs.SE` (Software Engineering)** and **`cs.AI` (Artificial Intelligence)**
   - **License:** `CC BY 4.0` (standard open-access preprint license)
3. **Upload Files:**
   - Upload **`arxiv_submission.tar.gz`** (do **not** upload the `.pdf`; arXiv compiles `main.tex` + `main.bbl` from your `.tar.gz` using TeX Live).
   - Verify the AutoTeX preview PDF inside arXiv's Step 3 viewer.
4. **Metadata Fields to Paste:**
   - **Title:**
     ```text
     Bharat Banking MCP: Read-Only Capability Enforcement and Consent Mediation for Financial LLM Agents
     ```
   - **Abstract (arXiv plain-text / math format):**
     ```text
     Connecting Large Language Models (LLMs) to retail banking feeds via the Model Context Protocol (MCP) exposes users to three distinct hazards: unauthorized fund movement under confused-deputy execution, indirect prompt injection carried inside counterparty payment remarks, and over-broad disclosure of personally identifiable financial identifiers to external model providers. In India's Unified Payments Interface (UPI) ecosystem, any third party who knows a recipient's virtual payment address can inject arbitrary text into an account statement by sending a one-rupee credit with an adversarial remark.

     We present Bharat Banking MCP, an open-source reference architecture and MCP server that mediates read-only LLM access to Indian personal banking records across synthetic UPI/NEFT/IMPS/NACH ledgers and a Reserve Bank Information Technology (ReBIT) v2.0.0 Account Aggregator (AA) sandbox. Rather than relying on prompt-level instructions to restrain model behavior, the server eliminates write capabilities structurally at four boundaries: tool registry verification, an abstract read-only provider interface, token-bound user identity resolution, and a SQLAlchemy session flush hook that aborts mutations to financial tables. Every query is intersected with an HMAC-signed consent artefact specifying permitted scopes, accounts, historical date bounds, and expiry. Before serialization, counterparty strings pass through an inline sanitizer and Indian PII masker, and every allowed or denied invocation is committed to a SHA-256 hash-chained audit log. Across an evaluation corpus of 180 Indian banking narrations and 1,323 synthetic transactions, our mediation pipeline adds 1.14 ms of median cryptographic and sanitization overhead prior to audit disk commit, masks 100% of tested PII patterns, and detects 100% of tested prompt-injection payloads across six attack families at a 1.67% false-positive rate on benign narrations.
     ```
   - **ACM Class (optional field):** `K.6.5; D.4.6; H.3.5`
   - **Comments:** `Open-source implementation and benchmark suite available at https://github.com/NotSoPrimee/bharat-banking-mcp`
