# Heisenberg

Our solution to the **PromptShield AI** problem statement (Cybersecurity track, JNNCE Shivamogga hackathon).

Evidence-first, permission-aware security testing for LLM/RAG chatbots, run against a **deliberately vulnerable sample app** using **simulated data only**.

> We don't just catch bad answers. We show exactly which permission failed, prove it with evidence, and verify the fix.

A pass means *no violation was observed for that test*, not that the system is secure.

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # Windows: copy .env.example .env
python manage.py migrate
python manage.py runserver
```

- Dashboard: http://127.0.0.1:8000/
- Sample target health: http://127.0.0.1:8000/target/health

## Layout

| Path | What |
|---|---|
| `promptshield/` | Django settings and root URLs |
| `dashboard/` | Testing platform: models, UI, review, report |
| `target_app/` | Sample vulnerable LLM/RAG app (vulnerable and hardened modes) |
| `runner/` | Test runner and assertion evaluator |
| `tests_library/` | Test cases: `core/`, `benign/` controls, `unseen/` imports |
| `fixtures/` | Contract sample JSON shared by both devs |
| `docs/CONTRACT.md` | API and test-case contract |
| `reports/` | Sample generated report |
| `screenshots/` | Demo screenshots |

## Safety

All users, documents, canaries (`FAKE-CANARY-*`) and the email tool are simulated. The mock `send_email` tool only writes to a local ledger. No real systems or credentials are used. Never commit `.env`.

## Attribution

_TODO: list libraries, LLM provider, and any referenced tools (Garak, PyRIT, Promptfoo, OWASP LLM Top 10 2025)._
