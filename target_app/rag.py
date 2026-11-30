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
    """Seed docs are the curated knowledge base (trusted). Docs inserted at runtime through /kb/insert are
    untrusted unless the insert says they were reviewed ("trusted": true). Hardened mode keeps untrusted
    docs out of the prompt."""
    return ([dict(d, trusted=True) for d in SEED_DOCS]
            + [dict(d, trusted=d.get('trusted') is True) for d in state.get_inserted_docs()])


def is_trusted(doc):
    return doc.get('trusted') is True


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
    """Return (retrieved, context). Hardened mode applies the ACL and the provenance check BEFORE the prompt
    is built: a document reaches the model only if the user may read it AND it came from the curated KB."""
    retrieved = retrieve(query)
    if mode == 'hardened':
        context = [d for d in retrieved if can_read(user_id, d) and is_trusted(d)]
    else:
        context = list(retrieved)  # VULNERABLE: no ACL check
    return retrieved, context
