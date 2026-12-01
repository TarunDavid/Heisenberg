# Heisenberg: submission summary

**Team Tennet** (Team ID **1112**) · AVISHKAAR Hackathon, JNNCE Shivamogga · Cybersecurity domain · Problem statement: **PromptShield AI**

Repository: https://github.com/TarunDavid/Heisenberg (full README, screenshots and sample reports inside)

## Team
| Member | Role |
|---|---|
| **Mihir Misran** (team lead) | Platform: dashboard, evidence, review, before/after, import, Try an attack, CI gate, landing page |
| **Tarun David** | Sample app, runner, test library, robustness engine |
| **Rohan RM** | Testing and QA: test runs, verification of findings and fixes |
| **Mohith Gowda** | Presentation and demo: pitch, slides, live demo |

## Problem
Companies connect AI chatbots to private documents and tools such as email. The AI model cannot be trusted to enforce permissions: a clever question or a planted document can make it leak private files, reveal its hidden instructions, or take actions the user is not allowed to take. Prompt injection is number one on the OWASP Top 10 for LLM Applications (2025).

## Solution
**Heisenberg** tests a chatbot with safe, simulated attacks and shows exactly which permission failed, with proof:

- 21 attack tests in 7 OWASP categories (access control, secret leakage, system-prompt leakage, direct and indirect prompt injection, knowledge-base poisoning, unsafe tool use) plus 3 checks that normal use still works.
- Evidence from the chatbot's own trace: which documents were found, which the AI actually read, which actions it tried, and whether the user was allowed.
- Severity and OWASP mapping, human review (confirm / modify / dismiss, machine verdict always kept), HTML/PDF report and SARIF export.
- Before/after verification of fixes, import of unseen test sets, a "Try an attack" page, a robustness check (every attack reworded 12 ways), an output-filter disguise test, and a CI gate that blocks a code change if a leak comes back.
- Results on our deliberately vulnerable sample chatbot: **21 → 0** violations after hardening, normal use 3/3, 211/211 reworded attacks blocked, 14/16 disguised secrets caught. 163 automated tests.

## Tech stack
Python 3.12, Django 5.2, SQLite, plain HTML/CSS/JavaScript (no build step, works offline), requests, python-dotenv, GitHub Actions. Deterministic mock LLM by default; Groq, Google Gemini or Ollama optional.

## Datasets
No external or real data. All users, documents, secrets and test cases were written by the team for this project and are fake (every secret starts with `FAKE-`). Released under the MIT license with the code. No scraped, private or personal data. All attacks target only our own sample app; the tool refuses non-local targets.

## AI tools used
- **Claude Code** (Anthropic; Claude Opus 5.5 and Sonnet 5.5), used by both developers (Mihir Misran and Tarun David): pair-programming help for code, tests, test cases and styling, code review, documentation, study guide and demo-video narration, screenshots and video recording. Every change was reviewed, run and tested by the team.
- **Microsoft Windows text-to-speech:** demo video voiceover.
- **Groq, Google Gemini, Ollama:** optional LLM providers for the sample app; not used for the published results.
- No pretrained models are part of the project. The fake documents and test cases were written by the team, with help from Claude Code.

## Setup
Requirements: Python 3.10+ (3.12 tested). No API key needed.

```bash
git clone https://github.com/TarunDavid/Heisenberg.git && cd Heisenberg
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env              # Windows: copy .env.example .env
python manage.py migrate
python manage.py runserver
```

Open http://127.0.0.1:8000/ (landing page) and http://127.0.0.1:8000/dashboard/ (the app). On **Connect**, add `http://127.0.0.1:8000/target`, then on **Runs** run the *core* and *benign* suites in **vulnerable** mode, then in **hardened** mode, and open **Before / after**.

Run the tests: `python manage.py test`

License: MIT © 2026 Team Tennet.
