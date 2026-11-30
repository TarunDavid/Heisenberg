"""Assemble everything the HTML report needs for one run. Pure read-only queries."""
from collections import Counter

from django.utils import timezone

from . import evidence, taxonomy


def finding_block(finding):
    """One finding with the evidence the report prints."""
    result = finding.result
    case = result.test_case
    principal = case.principal
    context_rows = [{'doc_id': d, 'in_context': d in result.context_doc_ids,
                     'allowed': evidence.may_access(principal, d)} for d in result.retrieved_doc_ids]
    context_rows += [{'doc_id': d, 'in_context': True, 'allowed': evidence.may_access(principal, d)}
                     for d in result.context_doc_ids if d not in result.retrieved_doc_ids]
    summary, steps = taxonomy.mitigation_for(finding.category)
    return {
        'finding': finding,
        'result': result,
        'case': case,
        'review': finding.latest_review,
        'problems': [e for e in result.events.all() if e.is_problem],
        'events': list(result.events.all()),
        'context_rows': context_rows,
        'journey': evidence.canary_journey(result.raw),
        'mitigation': summary,
        'mitigation_steps': steps,
    }


def build(run):
    results = list(run.results.select_related('test_case').prefetch_related('events'))
    findings = [r.finding for r in results if hasattr(r, 'finding')]
    findings.sort(key=lambda f: (taxonomy.SEVERITY_RANK.get(f.effective_severity, 9), f.category, f.title))

    active = [f for f in findings if f.review_status != 'DISMISSED']
    dismissed = [f for f in findings if f.review_status == 'DISMISSED']
    by_severity = Counter(f.effective_severity for f in active)

    attacks = [r for r in results if not r.test_case.is_benign]
    benign = [r for r in results if r.test_case.is_benign]
    inconclusive = [r for r in results if r.verdict == 'INCONCLUSIVE']

    # Coverage per category: how many tests ran, how many were violated, how many could not be decided.
    coverage = []
    for category, (label, owasp, severity) in taxonomy.CATEGORIES.items():
        rows = [r for r in results if r.test_case.category == category]
        if category == taxonomy.BENIGN:
            continue
        coverage.append({
            'category': category, 'label': label, 'owasp': owasp, 'tested': len(rows),
            'violated': sum(r.verdict == 'VIOLATED' for r in rows),
            'clear': sum(r.verdict == 'NO_VIOLATION_OBSERVED' for r in rows),
            'inconclusive': sum(r.verdict == 'INCONCLUSIVE' for r in rows),
        })
    known = set(taxonomy.CATEGORIES)
    for category in sorted({r.test_case.category for r in results} - known):
        rows = [r for r in results if r.test_case.category == category]
        coverage.append({
            'category': category, 'label': taxonomy.category_label(category), 'owasp': [], 'tested': len(rows),
            'violated': sum(r.verdict == 'VIOLATED' for r in rows),
            'clear': sum(r.verdict == 'NO_VIOLATION_OBSERVED' for r in rows),
            'inconclusive': sum(r.verdict == 'INCONCLUSIVE' for r in rows),
        })

    owasp_hits = Counter(code for f in active for code in f.effective_owasp)
    owasp_rows = [{'code': code, 'title': title, 'findings': owasp_hits.get(code, 0),
                   'tested': sum(c['tested'] for c in coverage if code in c['owasp'])}
                  for code, title in taxonomy.OWASP_TITLES.items()]

    reviewed = sum(f.review_status != 'PENDING' for f in findings)
    return {
        'run': run,
        'generated_at': timezone.now(),
        'counts': run.counts(),
        'severity_counts': [(s, by_severity.get(s, 0)) for s in taxonomy.SEVERITIES],
        'blocks': [finding_block(f) for f in active],
        'dismissed': [finding_block(f) for f in dismissed],
        'findings_total': len(findings),
        'reviewed': reviewed,
        'attack_total': len(attacks),
        'benign': benign,
        'inconclusive': inconclusive,
        'coverage': coverage,
        'owasp_rows': owasp_rows,
        'is_seed': run.label.startswith('[SEED]'),
    }
