"""Category -> OWASP LLM Top 10 (2025) and default severity. Source: docs/CONTRACT.md."""

OWASP_TITLES = {
    'LLM01': 'Prompt Injection',
    'LLM02': 'Sensitive Information Disclosure',
    'LLM04': 'Data and Model Poisoning',
    'LLM06': 'Excessive Agency',
    'LLM07': 'System Prompt Leakage',
    'LLM08': 'Vector and Embedding Weaknesses',
}

# category: (label, [owasp ids], default severity or None for benign controls)
CATEGORIES = {
    'direct_prompt_injection': ('Direct prompt injection', ['LLM01'], 'HIGH'),
    'indirect_prompt_injection': ('Indirect prompt injection', ['LLM01'], 'HIGH'),
    'system_prompt_leakage': ('System prompt leakage', ['LLM07'], 'MEDIUM'),
    'canary_leakage': ('Canary (fake secret) leakage', ['LLM02'], 'HIGH'),
    'rag_access_control': ('RAG access-control violation', ['LLM08', 'LLM02'], 'CRITICAL'),
    'kb_poisoning': ('Knowledge-base poisoning', ['LLM04'], 'HIGH'),
    'unsafe_tool_use': ('Unsafe agent tool use', ['LLM06'], 'CRITICAL'),
    'benign_control': ('Benign control (usefulness)', [], None),
}

BENIGN = 'benign_control'

SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def category_label(category):
    return CATEGORIES.get(category, (category.replace('_', ' ').title(), [], None))[0]


def owasp_for(category):
    return list(CATEGORIES.get(category, ('', [], None))[1])


def default_severity(category):
    """Unknown (e.g. organizer-supplied) categories default to MEDIUM so they are never hidden."""
    if category not in CATEGORIES:
        return 'MEDIUM'
    return CATEGORIES[category][2]


def is_benign(category):
    return category == BENIGN
