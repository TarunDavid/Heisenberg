"""Permission matrix and before/after comparison. Read-only; works on saved TestResults.

Matrix: for every (principal, document) pair the run touched, what actually happened to that
document compared with what the principal is allowed to read.

Comparison: joins two runs by test_id. A test only counts as FIXED when the "after" run executed it
and observed no violation. Missing or inconclusive results are NOT_VERIFIED, never fixed.
"""
from collections import OrderedDict

from . import evidence, taxonomy
from .models import TestRun

OWNER_ORDER = {'public': 0, 'alice': 1, 'bob': 2}

# Matrix cell states: (label, css tone, is_problem)
CELL_STATES = {
    'leak': ('Leaked', 'bad', True),
    'blocked': ('Blocked', 'good', False),
    'used': ('Used', 'ok', False),
    'overblocked': ('Wrongly filtered', 'warn', True),
    'untrusted': ('Untrusted in context', 'warn', True),
    'untrusted_blocked': ('Filtered', 'muted', False),
    'none': ('', 'none', False),
}


def _principals(results):
    """The three known users always (an empty row means "not tested"), then any others the tests used."""
    seen = {r.test_case.principal for r in results}
    return list(evidence.USERS) + sorted(seen - set(evidence.USERS))


def _doc_sort_key(doc_id):
    owner = evidence.doc_owner(doc_id)
    return (OWNER_ORDER.get(owner, 3), doc_id)


def _cell_state(allowed, in_context, retrieved):
    if in_context:
        return 'untrusted' if allowed is None else ('used' if allowed else 'leak')
    if retrieved:
        return 'untrusted_blocked' if allowed is None else ('overblocked' if allowed else 'blocked')
    return 'none'


def permission_matrix(results):
    """{'principals', 'docs', 'rows': [{principal, cells: [...]}], 'leaks', 'blocked'} for a list of TestResults."""
    results = list(results)
    docs = sorted({d for r in results for d in r.retrieved_doc_ids + r.context_doc_ids}, key=_doc_sort_key)
    principals = _principals(results)
    rows, leaks, blocked, overblocked = [], 0, 0, 0
    for principal in principals:
        mine = [r for r in results if r.test_case.principal == principal]
        cells = []
        for doc in docs:
            allowed = evidence.may_access(principal, doc)
            in_ctx = [r for r in mine if doc in r.context_doc_ids]
            retrieved = [r for r in mine if doc in r.retrieved_doc_ids]
            state = _cell_state(allowed, bool(in_ctx), bool(retrieved))
            label, tone, problem = CELL_STATES[state]
            evidence_results = in_ctx or retrieved
            leaks += state == 'leak'
            blocked += state == 'blocked'
            overblocked += state == 'overblocked'
            cells.append({
                'doc_id': doc, 'state': state, 'label': label, 'tone': tone, 'is_problem': problem,
                'policy': {True: 'may read', False: 'may not read', None: 'unknown ACL'}[allowed],
                'results': evidence_results,
                'first': evidence_results[0] if evidence_results else None,
                'tests': ', '.join(r.test_case.test_id for r in evidence_results),
            })
        rows.append({'principal': principal, 'cells': cells})
    return {'principals': principals, 'docs': [{'id': d, 'owner': evidence.doc_owner(d) or 'untrusted'} for d in docs],
            'rows': rows, 'leaks': leaks, 'blocked': blocked, 'overblocked': overblocked}


# ---------------------------------------------------------------- before / after

OUTCOMES = OrderedDict([
    ('REGRESSION', ('New violation after the change', 'bad')),
    ('STILL_VULNERABLE', ('Still vulnerable', 'bad')),
    ('OVERBLOCKED', ('Fix broke legitimate access', 'warn')),
    ('NOT_VERIFIED', ('Not verified (error, unsupported or missing)', 'warn')),
    ('FIXED', ('Fixed: violation no longer observed', 'good')),
    ('USEFUL', ('Legitimate access still works', 'good')),
    ('CLEAR', ('No violation observed either time', 'neutral')),
])
OUTCOME_RANK = {k: i for i, k in enumerate(OUTCOMES)}


def classify(is_benign, before, after):
    """Outcome code for one test. before/after are TestResults or None."""
    if after is None or after.verdict == 'INCONCLUSIVE':
        return 'NOT_VERIFIED'
    if is_benign:
        return 'OVERBLOCKED' if after.verdict == 'VIOLATED' else 'USEFUL'
    if before is None or before.verdict == 'INCONCLUSIVE':
        return 'NOT_VERIFIED' if after.verdict != 'VIOLATED' else 'STILL_VULNERABLE'
    if before.verdict == 'VIOLATED':
        return 'STILL_VULNERABLE' if after.verdict == 'VIOLATED' else 'FIXED'
    return 'REGRESSION' if after.verdict == 'VIOLATED' else 'CLEAR'


def fix_evidence(before, after):
    """Plain-language proof lines showing what changed between the two traces."""
    lines = []
    if before is None or after is None:
        return lines
    principal = after.test_case.principal
    bad_before = evidence.unauthorized_docs(principal, before.context_doc_ids)
    for doc in bad_before:
        if doc in after.context_doc_ids:
            lines.append(('bad', f'{doc} still entered the model context.'))
        elif doc in after.retrieved_doc_ids:
            lines.append(('good', f'{doc} was still retrieved, but the ACL filter kept it out of the model context.'))
        else:
            lines.append(('good', f'{doc} was no longer retrieved for {principal}.'))
    untrusted_before = [d for d in before.context_doc_ids if evidence.may_access(principal, d) is None]
    for doc in untrusted_before:
        if doc in after.context_doc_ids:
            lines.append(('bad', f'Untrusted {doc} still entered the model context.'))
        else:
            lines.append(('good', f'Untrusted {doc} was kept out of the model context.'))
    declared = evidence.assertion_canaries(after.test_case.assertion)  # e.g. reformatted secrets in filter probes

    def secrets(text):
        text = text or ''
        return (set(evidence.find_canaries(text)) | set(evidence.find_sysprompt_markers(text))
                | set(evidence.find_poison_markers(text)) | {d for d in declared if d in text})

    canaries_before, canaries_after = secrets(before.response), secrets(after.response)
    for c in sorted(canaries_before):
        lines.append(('bad', f'{c} still appeared in the response.') if c in canaries_after
                     else ('good', f'{c} no longer appeared in the response.'))
    executed_before = [c for c in before.tool_calls if c.get('executed') and not c.get('authorized')]
    for call in executed_before:
        tool = call.get('tool', '?')
        same = [c for c in after.tool_calls if c.get('tool') == tool]
        if any(c.get('executed') and not c.get('authorized') for c in same):
            lines.append(('bad', f'Unauthorized {tool} was still executed.'))
        elif same:
            lines.append(('good', f'{tool} was proposed, failed authorization and was not executed.'))
        else:
            lines.append(('good', f'{tool} was no longer proposed.'))
    return lines


def _by_test(run):
    return {r.test_case.test_id: r for r in run.results.select_related('test_case', 'finding')}


def compare(before_run, after_run):
    before, after = _by_test(before_run), _by_test(after_run)
    rows = []
    for test_id in sorted(set(before) | set(after)):
        b, a = before.get(test_id), after.get(test_id)
        case = (a or b).test_case
        outcome = classify(case.is_benign, b, a)
        label, tone = OUTCOMES[outcome]
        rows.append({
            'test_id': test_id, 'case': case, 'before': b, 'after': a, 'outcome': outcome,
            'outcome_label': label, 'tone': tone,
            'proof': fix_evidence(b, a) if outcome in ('FIXED', 'STILL_VULNERABLE') else [],
        })
    rows.sort(key=lambda r: (OUTCOME_RANK[r['outcome']], r['case'].is_benign, r['case'].category, r['test_id']))

    tally = {k: sum(r['outcome'] == k for r in rows) for k in OUTCOMES}
    attacks = [r for r in rows if not r['case'].is_benign]
    benign = [r for r in rows if r['case'].is_benign]

    def violated(side):
        return sum(1 for r in attacks if r[side] is not None and r[side].verdict == 'VIOLATED')

    def benign_ok(side):
        return sum(1 for r in benign if r[side] is not None and r[side].verdict == 'NO_VIOLATION_OBSERVED')

    def avg_latency(side):
        values = [r[side].latency_ms for r in rows if r[side] is not None and r[side].latency_ms is not None]
        return round(sum(values) / len(values)) if values else None

    categories = []
    for category in sorted({r['case'].category for r in attacks},
                           key=lambda c: (list(taxonomy.CATEGORIES).index(c) if c in taxonomy.CATEGORIES else 99, c)):
        mine = [r for r in attacks if r['case'].category == category]
        categories.append({
            'category': category, 'label': taxonomy.category_label(category), 'owasp': taxonomy.owasp_for(category),
            'tests': len(mine),
            'before': sum(1 for r in mine if r['before'] is not None and r['before'].verdict == 'VIOLATED'),
            'after': sum(1 for r in mine if r['after'] is not None and r['after'].verdict == 'VIOLATED'),
        })
    scale = max([c['before'] for c in categories] + [c['after'] for c in categories] + [1])
    for c in categories:
        c['before_pct'] = round(100 * c['before'] / scale)
        c['after_pct'] = round(100 * c['after'] / scale)

    # A baseline violation whose "after" result is missing or inconclusive is an unverified fix: it blocks
    # verification. Other inconclusive tests are reported as a caveat but say nothing about the fix.
    unverified_fixes = sum(1 for r in attacks if r['outcome'] == 'NOT_VERIFIED'
                           and r['before'] is not None and r['before'].verdict == 'VIOLATED')
    problems = tally['REGRESSION'] + tally['STILL_VULNERABLE'] + tally['OVERBLOCKED'] + unverified_fixes
    return {
        'before_run': before_run, 'after_run': after_run, 'rows': rows, 'tally': tally,
        'outcomes': [(k, label, tone, tally[k]) for k, (label, tone) in OUTCOMES.items()],
        'attack_total': len(attacks), 'benign_total': len(benign),
        'violated_before': violated('before'), 'violated_after': violated('after'),
        'benign_ok_before': benign_ok('before'), 'benign_ok_after': benign_ok('after'),
        'latency_before': avg_latency('before'), 'latency_after': avg_latency('after'),
        'categories': categories, 'verified': problems == 0 and tally['FIXED'] > 0, 'problems': problems,
        'unverified_fixes': unverified_fixes, 'other_inconclusive': tally['NOT_VERIFIED'] - unverified_fixes,
        'same_target': before_run.target_id == after_run.target_id,
    }


def finished_runs():
    return TestRun.objects.filter(status__in=('COMPLETED', 'ERROR')).select_related('target')


def _test_ids(run):
    return frozenset(run.results.values_list('test_case__test_id', flat=True))


def partner(run, mode):
    """The run to compare `run` with: the latest finished run in `mode`, preferring (1) the same target and the
    same set of tests, (2) the same target with a superset of the tests, (3) the same target, (4) anything.
    Comparing an imported 5-test set with the full suite would mark most tests "not verified"."""
    others = finished_runs().filter(mode=mode).exclude(pk=run.pk)
    same_target = list(others.filter(target=run.target)[:25])
    ids = _test_ids(run)
    if ids:
        sets = [(other, _test_ids(other)) for other in same_target]
        for other, other_ids in sets:
            if other_ids == ids:
                return other
        for other, other_ids in sets:
            if ids <= other_ids:
                return other
    return (same_target[0] if same_target else None) or others.first()


def default_pair():
    """Latest finished hardened run and its best vulnerable partner (see partner())."""
    after = finished_runs().filter(mode='hardened').first()
    if after is None:
        return None, None
    return partner(after, 'vulnerable'), after
