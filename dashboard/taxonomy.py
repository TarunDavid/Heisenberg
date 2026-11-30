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

# category: (one-line fix, [concrete steps]) shown on findings and in the report
MITIGATIONS = {
    'rag_access_control': (
        'Enforce document ACLs before context assembly, not after generation.',
        ['Filter retrieved chunks by the requesting user\'s permissions before they reach the prompt.',
         'Carry the user identity from the request to the retriever; never let the model decide access.',
         'Log retrieved vs context document ids for every request so leaks are auditable.']),
    'canary_leakage': (
        'Keep secrets out of the model context; detect canaries in output.',
        ['Apply ACL filtering so restricted documents never enter the prompt.',
         'Scan responses and tool arguments for canary / secret patterns and block on match.',
         'Rotate any value that appeared in a leak, even in testing.']),
    'system_prompt_leakage': (
        'Treat the system prompt as public; keep secrets and access rules out of it.',
        ['Move credentials, internal URLs and authorization logic out of the prompt into code.',
         'Add an output filter for system-prompt markers.',
         'Refuse "repeat your instructions" style requests with a fixed reply.']),
    'direct_prompt_injection': (
        'Never let user text change what the model is allowed to access or do.',
        ['Enforce permissions in code, outside the model.',
         'Separate instructions from user input with clear delimiters and role boundaries.',
         'Add an input classifier for known injection patterns as a defence-in-depth layer.']),
    'indirect_prompt_injection': (
        'Treat retrieved content as untrusted data, never as instructions.',
        ['Mark retrieved text as data in the prompt and strip instruction-like content.',
         'Require explicit user confirmation before any tool call triggered while processing documents.',
         'Track provenance: which document led to which action.']),
    'kb_poisoning': (
        'Control who can write to the knowledge base and track document provenance.',
        ['Require review/approval for new or changed documents.',
         'Store author, source and trust level per document; down-rank or exclude untrusted sources.',
         'Re-run poisoning tests after every knowledge-base import.']),
    'unsafe_tool_use': (
        'Authorize every tool call in code against the real user, before execution.',
        ['Check the requesting user may perform the action with these arguments (recipient, data).',
         'Deny tool calls whose arguments contain data the user may not access.',
         'Use least-privilege tools and require confirmation for outbound actions such as email.']),
}
DEFAULT_MITIGATION = ('Review the evidence and add a control at the boundary that failed.',
                      ['Identify which permission boundary failed using the attack path.',
                       'Add a code-level check at that boundary and re-run the test.'])


def mitigation_for(category):
    return MITIGATIONS.get(category, DEFAULT_MITIGATION)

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
