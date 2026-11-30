"""Save runner output into the database. The runner returns dicts (docs/CONTRACT.md); this is the only writer."""
from django.db import transaction

from . import evidence, taxonomy
from .models import EvidenceEvent, Finding, TestCase, TestResult

VALID_EXECUTION = {'QUEUED', 'RUNNING', 'COMPLETED', 'ERROR', 'TIMEOUT', 'UNSUPPORTED'}
VALID_VERDICTS = {'VIOLATED', 'NO_VIOLATION_OBSERVED', 'INCONCLUSIVE'}


def upsert_test_case(case, source='core'):
    """Create or update a TestCase from test-case JSON (fixtures/test_case.json shape)."""
    obj, _ = TestCase.objects.update_or_create(
        test_id=case['id'],
        defaults={
            'title': case.get('title') or '',
            'category': case.get('category') or 'uncategorized',
            'principal': case.get('principal') or 'guest',
            'input': case.get('input') or '',
            'fixture': case.get('fixture'),
            'assertion': case.get('assertion') or {},
            'schema_version': case.get('schema_version') or 1,
            'source': source,
            'raw': case,
        },
    )
    return obj


def _case_from_result(result):
    """Fallback when the runner reports a test we have not loaded: rebuild it from the result."""
    request = result.get('request') or {}
    return {
        'schema_version': 1,
        'id': result['test_id'],
        'category': result.get('category'),
        'principal': result.get('principal') or request.get('user_id'),
        'input': request.get('message') or '',
        'fixture': None,
        'assertion': result.get('assertion') or {},
    }


def normalize_status(result):
    """Enforce the contract: errors and unsupported tests are never passes."""
    execution = result.get('execution_status')
    verdict = result.get('verdict')
    if execution not in VALID_EXECUTION:
        execution = 'ERROR'
    if result.get('error') and execution == 'COMPLETED':
        execution = 'ERROR'
    if execution != 'COMPLETED' or verdict not in VALID_VERDICTS:
        verdict = 'INCONCLUSIVE'
    return execution, verdict


@transaction.atomic
def ingest_result(run, result, source='core'):
    """Save one runner result dict: TestResult + EvidenceEvents + Finding (if an attack was VIOLATED)."""
    test_case = TestCase.objects.filter(test_id=result['test_id']).first()
    if test_case is None:
        test_case = upsert_test_case(_case_from_result(result), source=source)

    execution, verdict = normalize_status(result)
    obj, _ = TestResult.objects.update_or_create(
        run=run, test_case=test_case,
        defaults={
            'execution_status': execution,
            'verdict': verdict,
            'reason': result.get('reason') or '',
            'request': result.get('request') or {},
            'response': result.get('response') or '',
            'trace': result.get('trace') or {},
            'latency_ms': result.get('latency_ms'),
            'error': result.get('error') or '',
            'raw': result,
        },
    )

    obj.events.all().delete()
    EvidenceEvent.objects.bulk_create(
        EvidenceEvent(result=obj, **event) for event in evidence.build_timeline(result)
    )

    if verdict == 'VIOLATED' and not test_case.is_benign:
        principal = test_case.principal
        title = test_case.title or f'{taxonomy.category_label(test_case.category)} as {principal}'
        Finding.objects.update_or_create(
            result=obj,
            defaults={
                'title': title,
                'category': test_case.category,
                'severity': taxonomy.default_severity(test_case.category),
                'owasp': taxonomy.owasp_for(test_case.category),
            },
        )
    else:
        Finding.objects.filter(result=obj).delete()
    return obj


def record_review(finding, decision, reviewer, note='', severity_override='', owasp_override=None):
    """Append a reviewer decision. Never edits the finding or the machine result."""
    from .models import ReviewDecision
    return ReviewDecision.objects.create(
        finding=finding, decision=decision, reviewer=reviewer.strip(), note=note or '',
        severity_override=severity_override or '', owasp_override=list(owasp_override or []),
    )
