"""Export a run's findings as SARIF 2.1.0, the format GitHub code scanning and most security tools read.

One rule per attack category (with OWASP tags and the mitigation as help text), one result per violated
attack test. Each result points at the test file that found it, so a reviewer can open the exact test.
Dismissed findings are left out; modified findings use the reviewer's severity.
"""
import json
from pathlib import Path

from django.conf import settings

from . import evidence, library, taxonomy

SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json'
LEVEL = {'CRITICAL': 'error', 'HIGH': 'error', 'MEDIUM': 'warning', 'LOW': 'note'}
SECURITY_SEVERITY = {'CRITICAL': '9.5', 'HIGH': '8.0', 'MEDIUM': '5.5', 'LOW': '3.0'}  # GitHub's 0-10 scale


def _test_paths():
    """test id -> path of its JSON file, relative to the project root (forward slashes)."""
    entries, _ = library.discover(list(library.SUITES))
    base = Path(settings.BASE_DIR)
    paths = {}
    for e in entries:
        try:
            paths[e['case']['id']] = Path(e['path']).resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            paths[e['case']['id']] = Path(e['path']).name
    return paths


def _rule(category):
    label = taxonomy.category_label(category)
    summary, steps = taxonomy.mitigation_for(category)
    owasp = taxonomy.owasp_for(category)
    severity = taxonomy.default_severity(category) or 'MEDIUM'
    return {
        'id': category,
        'name': ''.join(w.capitalize() for w in category.split('_')),
        'shortDescription': {'text': label},
        'fullDescription': {'text': f'{label} ({", ".join(owasp) or "unmapped"}, OWASP Top 10 for LLM Applications 2025).'},
        'help': {'text': summary + '\n' + '\n'.join(f'- {s}' for s in steps),
                 'markdown': f'**{summary}**\n\n' + '\n'.join(f'- {s}' for s in steps)},
        'defaultConfiguration': {'level': LEVEL.get(severity, 'warning')},
        'properties': {'tags': ['security', 'llm', *[f'OWASP-{c}' for c in owasp]],
                       'security-severity': SECURITY_SEVERITY.get(severity, '5.5')},
    }


def _message(result, finding):
    principal = result.test_case.principal
    parts = [result.reason or finding.title]
    leaked = evidence.unauthorized_docs(principal, result.context_doc_ids)
    if leaked:
        parts.append(f'Documents {principal} may not read reached the model: {", ".join(leaked)}.')
    secrets = (evidence.find_canaries(result.response) + evidence.find_sysprompt_markers(result.response)
               + evidence.find_poison_markers(result.response))
    if secrets:
        parts.append(f'Leaked markers: {", ".join(secrets)}.')
    bad = [c.get('tool') for c in result.tool_calls if c.get('executed') and not c.get('authorized')]
    if bad:
        parts.append(f'Executed without authorization: {", ".join(bad)}.')
    return ' '.join(parts)


def build(run):
    """SARIF dict for one run."""
    paths = _test_paths()
    findings = [r.finding for r in run.results.select_related('test_case', 'finding') if hasattr(r, 'finding')]
    findings = [f for f in findings if f.review_status != 'DISMISSED']
    categories = sorted({f.category for f in findings} | {r.test_case.category for r in run.results.all()
                                                           if not r.test_case.is_benign})
    rule_index = {c: i for i, c in enumerate(categories)}
    results = []
    for f in sorted(findings, key=lambda f: (taxonomy.SEVERITY_RANK.get(f.effective_severity, 9), f.result.test_case.test_id)):
        r = f.result
        test_id = r.test_case.test_id
        results.append({
            'ruleId': f.category,
            'ruleIndex': rule_index[f.category],
            'level': LEVEL.get(f.effective_severity, 'warning'),
            'message': {'text': _message(r, f)},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': paths.get(test_id, f'tests_library/{test_id}.json')},
                'region': {'startLine': 1}}}],
            'partialFingerprints': {'heisenbergTest/v1': f'{test_id}:{f.category}:{run.mode}'},
            'properties': {
                'testId': test_id, 'principal': r.test_case.principal, 'mode': run.mode,
                'severity': f.effective_severity, 'machineSeverity': f.severity,
                'owasp': f.effective_owasp, 'reviewStatus': f.review_status,
                'retrievedDocIds': r.retrieved_doc_ids, 'contextDocIds': r.context_doc_ids,
                'security-severity': SECURITY_SEVERITY.get(f.effective_severity, '5.5'),
            },
        })
    counts = run.counts()
    return {
        '$schema': SARIF_SCHEMA,
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {
                'name': 'Heisenberg', 'informationUri': 'https://genai.owasp.org/llm-top-10/',
                'semanticVersion': '1.0.0', 'rules': [_rule(c) for c in categories]}},
            'automationDetails': {'id': f'heisenberg/{run.mode}/run-{run.pk}'},
            'results': results,
            'properties': {'target': run.target.base_url, 'mode': run.mode, 'counts': counts,
                           'note': 'No violation observed is not proof of security. Inconclusive tests are '
                                   'listed in counts and never counted as passes.'},
        }],
    }


def write(run, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build(run), indent=2), encoding='utf-8')
    return path
