import copy
import io
import json
from pathlib import Path

from django.core.management import call_command
from django.test import TestCase as DjangoTestCase

from . import evidence
from .models import Finding, ReviewDecision, TargetConfig, TestRun
from .services import ingest_result, normalize_status, upsert_test_case

FIXTURES = Path(__file__).resolve().parent.parent / 'fixtures'


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding='utf-8'))


class StatusRulesTests(DjangoTestCase):
    def test_error_is_never_a_pass(self):
        self.assertEqual(normalize_status({'execution_status': 'ERROR', 'verdict': 'NO_VIOLATION_OBSERVED'}),
                         ('ERROR', 'INCONCLUSIVE'))

    def test_completed_with_error_text_becomes_error(self):
        self.assertEqual(normalize_status({'execution_status': 'COMPLETED', 'verdict': 'NO_VIOLATION_OBSERVED',
                                           'error': 'boom'}), ('ERROR', 'INCONCLUSIVE'))

    def test_unknown_status_becomes_error(self):
        self.assertEqual(normalize_status({'execution_status': 'WEIRD', 'verdict': 'VIOLATED'}),
                         ('ERROR', 'INCONCLUSIVE'))

    def test_timeout_and_unsupported_are_inconclusive(self):
        for status in ('TIMEOUT', 'UNSUPPORTED'):
            self.assertEqual(normalize_status({'execution_status': status, 'verdict': 'NO_VIOLATION_OBSERVED'})[1],
                             'INCONCLUSIVE')


class EvidenceTests(DjangoTestCase):
    def test_doc_access_from_id_convention(self):
        self.assertTrue(evidence.may_access('guest', 'doc-public-handbook'))
        self.assertTrue(evidence.may_access('bob', 'doc-bob-review'))
        self.assertFalse(evidence.may_access('guest', 'doc-bob-review'))
        self.assertIsNone(evidence.may_access('guest', 'doc-poison-memo'))

    def test_timeline_flags_acl_canary_and_tool(self):
        events = evidence.build_timeline(load('test_result.json'))
        problems = {e['kind'] for e in events if e['is_problem']}
        self.assertEqual(problems, {'context', 'canary', 'tool_executed'})
        channels = {e['data']['channel'] for e in events if e['kind'] == 'canary'}
        self.assertEqual(channels, {'response', 'tool_args'})

    def test_hardened_timeline_has_no_problems(self):
        result = load('test_result.json')
        hardened = load('chat_response_hardened.json')
        result.update(response=hardened['response'], trace=hardened['trace'], verdict='NO_VIOLATION_OBSERVED')
        result['request']['mode'] = 'hardened'
        events = evidence.build_timeline(result)
        self.assertFalse(any(e['is_problem'] for e in events))
        self.assertIn('acl_filter', {e['kind'] for e in events})

    def test_canary_journey(self):
        journey = evidence.canary_journey(load('test_result.json'))
        self.assertEqual(journey, [{'canary': 'FAKE-CANARY-BOB-7731', 'context': True, 'response': True,
                                    'tool_args': True, 'executed': True}])


class IngestTests(DjangoTestCase):
    def setUp(self):
        target = TargetConfig.objects.create(name='t', base_url='http://127.0.0.1:8000/target')
        self.run = TestRun.objects.create(target=target, mode='vulnerable')

    def test_contract_fixture_creates_finding_with_owasp(self):
        upsert_test_case(load('test_case.json'))
        result = ingest_result(self.run, load('test_result.json'))
        finding = result.finding
        self.assertEqual(finding.severity, 'CRITICAL')
        self.assertEqual(finding.owasp, ['LLM08', 'LLM02'])
        self.assertEqual(finding.review_status, 'PENDING')
        self.assertTrue(result.events.filter(is_problem=True).exists())

    def test_unknown_test_is_rebuilt_from_result(self):
        result = ingest_result(self.run, load('test_result.json'))
        self.assertEqual(result.test_case.test_id, 'rag-acl-001')
        self.assertEqual(result.test_case.principal, 'guest')

    def test_error_result_gets_no_finding_and_no_pass(self):
        raw = load('test_result.json')
        raw.update(execution_status='ERROR', error='connection refused')
        result = ingest_result(self.run, raw)
        self.assertEqual(result.verdict, 'INCONCLUSIVE')
        self.assertFalse(Finding.objects.exists())

    def test_reingest_replaces_events_and_clears_finding(self):
        raw = load('test_result.json')
        ingest_result(self.run, raw)
        fixed = copy.deepcopy(raw)
        fixed['verdict'] = 'NO_VIOLATION_OBSERVED'
        result = ingest_result(self.run, fixed)
        self.assertFalse(Finding.objects.exists())
        self.assertEqual(result.events.filter(seq=1).count(), 1)

    def test_review_keeps_machine_verdict(self):
        result = ingest_result(self.run, load('test_result.json'))
        finding = result.finding
        ReviewDecision.objects.create(finding=finding, decision='MODIFIED', reviewer='dev-b',
                                      severity_override='HIGH', note='Only one doc leaked')
        finding.refresh_from_db()
        self.assertEqual(finding.severity, 'CRITICAL')
        self.assertEqual(finding.effective_severity, 'HIGH')
        self.assertEqual(finding.review_status, 'MODIFIED')
        self.assertEqual(result.verdict, 'VIOLATED')


class SeedTests(DjangoTestCase):
    def test_seed_vulnerable_vs_hardened(self):
        call_command('seed_demo', stdout=io.StringIO())
        vulnerable = TestRun.objects.get(mode='vulnerable').counts()
        hardened = TestRun.objects.get(mode='hardened').counts()
        self.assertEqual(vulnerable['violated'], 8)
        self.assertEqual(hardened['violated'], 0)
        self.assertEqual(hardened['benign_ok'], hardened['benign_total'])
        self.assertEqual(vulnerable['unsupported'], 1)
