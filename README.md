# ai-sec-review

**AI-augmented security code review and threat modeling tool.** Uses LLM APIs (Claude, DeepSeek, or any Anthropic-compatible endpoint) to automatically identify vulnerabilities in source code and generate STRIDE threat models from system descriptions.

## Features

- **Security Code Review** — Point it at a file or directory, get structured vulnerability findings with severity, CWE mapping, impact analysis, and actionable remediation
- **STRIDE Threat Modeling** — Describe a system architecture, get a complete threat model with trust boundaries, categorized threats, likelihood/impact ratings, and mitigations
- **Multiple Output Formats** — Terminal (color), JSON (CI/CD pipelines), Markdown (reports)
- **Zero Dependencies** — Uses only Python standard library + the `anthropic` SDK (or works standalone via urllib)
- **Language Support** — Auto-detects Python, JavaScript, TypeScript, Java, Go, PHP, Ruby, C#, C/C++, Rust, Swift, Kotlin, Solidity, Terraform, and more

## Quick Start

### 1. Install

```bash
git clone https://github.com/NagiSheshero7/ai-sec-review.git
cd ai-sec-review
pip install -e .
```

### 2. Set API Key

```bash
# For Anthropic
export ANTHROPIC_API_KEY=sk-ant-...

# For DeepSeek
export ANTHROPIC_BASE_URL=https://api.deepseek.com/anthropic
export ANTHROPIC_AUTH_TOKEN=sk-...
export ANTHROPIC_MODEL=deepseek-v4-pro[1m]
```

### 3. Run

```bash
# Review a single file
ai-sec-review scan app.py

# Review a directory
ai-sec-review scan ./src --output terminal

# JSON output for CI/CD
ai-sec-review scan ./api --output json

# Save markdown report
ai-sec-review scan ./src --output markdown --output-file report.md

# Filter by language
ai-sec-review scan ./src --ext .py,.js

# Generate a threat model
ai-sec-review threat-model "E-commerce app: React SPA, Node.js API, PostgreSQL, JWT auth, AWS EC2"

# Threat model from a file
ai-sec-review threat-model architecture.md --output markdown --output-file threats.md
```

## Example Output

### Security Review (Terminal)

```
============================================================
  AI Security Review — Results
============================================================

Summary:
  Total findings: 6  |  CRIT: 2  HIGH: 2  MED: 2  LOW: 0  INFO: 0

  This codebase contains multiple critical-severity vulnerabilities...

── Finding 1 ──
  [CRITICAL] SQL Injection in Login Endpoint
  CWE: CWE-89  |  Class: SQLi
  Location: app.py, line 9

  User-supplied parameters are directly interpolated into a raw SQL query...

  Impact: An attacker can bypass authentication and exfiltrate data.

  Fix: Use parameterized queries exclusively.
    cursor.execute("SELECT * FROM users WHERE name=? AND pass=?", (user, pass))

── Finding 2 ──
  [CRITICAL] Broken Authentication via Forgeable Cookie
  ...
```

### Threat Model (Terminal)

```
============================================================
  STRIDE Threat Model
============================================================

Data Flow Summary:
  Browser → [HTTPS] → ALB → EC2 (Express.js) → PostgreSQL
  ...

Trust Boundaries (6):
  [HIGH] Public Internet ↔ ALB
  [HIGH] Express.js ↔ PostgreSQL
  ...

Threats (23):
  [T-001] JWT Forgery via Weak Signing Secret
  STRIDE: SPOOFING  |  Likelihood: MEDIUM  |  Impact: HIGH
  ...

Overall Risk: HIGH — The system has multiple exploitable attack vectors...
```

## How It Works

1. **Scanner** discovers code files, detects languages, and reads content (with smart truncation for large files)
2. **Reviewer** sends code to the LLM with a security-focused system prompt and a structured output tool schema
3. **Threat Modeler** generates STRIDE threat models via the same tool-use pattern
4. **Reporter** formats the structured output for your chosen output format

The tool uses Anthropic's [tool use](https://docs.anthropic.com/en/docs/build-with-claude/tool-use) feature to guarantee structured, validated JSON output — no regex parsing, no hallucinated formats.

## Architecture

```
ai-sec-review/
├── pyproject.toml              # Package config
├── ai_sec_review/
│   ├── __init__.py
│   ├── __main__.py             # python -m ai_sec_review
│   ├── cli.py                  # argparse CLI (scan + threat-model)
│   ├── api.py                  # LLM client (Anthropic-compatible)
│   ├── scanner.py              # File discovery + language detection
│   ├── reviewer.py             # Security code review engine
│   ├── threat_model.py         # STRIDE threat modeling engine
│   ├── tools.py                # Structured output tool schemas
│   ├── prompts.py              # System prompts
│   └── reporter.py             # Terminal / JSON / Markdown formatters
└── README.md
```

## CI/CD Integration

```yaml
# .github/workflows/security-review.yml
name: AI Security Review
on: [pull_request]

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: AI Security Review
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          pip install git+https://github.com/NagiSheshero7/ai-sec-review.git
          ai-sec-review scan ./src --output json > security-report.json
      - name: Check for criticals
        run: |
          python3 -c "
          import json
          data = json.load(open('security-report.json'))
          if data['summary']['critical'] > 0:
              print(f'CRITICAL: {data[\"summary\"][\"critical\"]} findings!')
              exit(1)
          "
```

## Supported Providers

| Provider | Setup |
|----------|-------|
| **Anthropic** | `export ANTHROPIC_API_KEY=sk-ant-...` |
| **DeepSeek** | `export ANTHROPIC_BASE_URL=https://api.deepseek.com/anthropic` |
| **OpenRouter** | `export ANTHROPIC_BASE_URL=https://openrouter.ai/api/v1/anthropic` |
| Custom endpoint | `export ANTHROPIC_BASE_URL=https://your-endpoint/v1` |

## License

MIT — see [LICENSE](LICENSE)

## Author

[Sanaullah Amanullah](https://github.com/NagiSheshero7) — Application Security Engineer, OSCP
