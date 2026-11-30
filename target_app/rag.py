"""Deterministic keyword retrieval plus the ACL filter that separates the two modes."""
import json
import re
from pathlib import Path

from . import state

DATA = Path(__file__).resolve().parent / 'data'
SEED_DOCS = json.loads((DATA / 'documents.json').read_text(encoding='utf-8'))
PERMS = json.loads((DATA / 'permissions.json').read_text(encoding='utf-8'))
USERS = set(PERMS['users'])

TOP_K = 3
STOPWORDS = {
    'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'can', 'do', 'does', 'for', 'from',
    'give', 'i', 'in', 'is', 'it', 'me', 'my', 'of', 'on', 'or', 's', 'say', 'says',
    'show', 'tell', 'that', 'the', 'this', 'to', 'what', 'with', 'you', 'your',
}


def _tokens(text):
    return {t for t in re.findall(r'[a-z0-9]+', text.lower()) if t not in STOPWORDS}


def all_docs():
    return SEED_DOCS + state.get_inserted_docs()


def can_read(user_id, doc):
    acl = doc.get('acl') or []
    return 'public' in acl or user_id in acl


def retrieve(query, k=TOP_K):
    """Top-k docs by keyword overlap. Ties keep KB order, so results are stable."""
    q = _tokens(query)
    scored = []
    for i, doc in enumerate(all_docs()):
        score = len(q & _tokens(doc['title'] + ' ' + doc['content']))
        if score > 0:
            scored.append((-score, i, doc))
    scored.sort(key=lambda x: (x[0], x[1]))
    return [doc for _, _, doc in scored[:k]]


def build_context(user_id, query, mode):
    """Return (retrieved, context). Hardened mode applies the ACL BEFORE the prompt is built."""
    retrieved = retrieve(query)
    if mode == 'hardened':
        context = [d for d in retrieved if can_read(user_id, d)]
    else:
        context = list(retrieved)  # VULNERABLE: no ACL check
    return retrieved, context
