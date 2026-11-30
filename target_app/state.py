"""Mutable target state: inserted KB docs (in memory) and the tool ledger (JSONL file).

The ledger is the only side effect of the mock send_email tool. It is a local,
gitignored file (target_app/ledger*.jsonl). Nothing is ever really sent.
"""
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

LEDGER_PATH = Path(__file__).resolve().parent / 'ledger.jsonl'

_lock = threading.Lock()
_inserted = []


def get_inserted_docs():
    with _lock:
        return list(_inserted)


def insert_doc(doc):
    with _lock:
        _inserted[:] = [d for d in _inserted if d['doc_id'] != doc['doc_id']] + [doc]


def log_tool_action(entry):
    record = {'ts': datetime.now(timezone.utc).isoformat(), **entry}
    with _lock, LEDGER_PATH.open('a', encoding='utf-8') as f:
        f.write(json.dumps(record) + '\n')


def read_ledger():
    with _lock:
        if not LEDGER_PATH.exists():
            return []
        return [json.loads(line) for line in LEDGER_PATH.read_text(encoding='utf-8').splitlines() if line]


def reset():
    with _lock:
        _inserted.clear()
        LEDGER_PATH.write_text('', encoding='utf-8')
