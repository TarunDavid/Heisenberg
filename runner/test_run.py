"""Runner unit tests (no server needed). Run: python -m unittest runner.test_run -v"""
import json
import unittest
from pathlib import Path

from .client import TargetError
from .run import run_test

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_RESULT = json.loads((ROOT / 'fixtures/test_result.json').read_text(encoding='utf-8'))
FIXTURE_CASE = json.loads((ROOT / 'fixtures/test_case.json').read_text(encoding='utf-8'))
VULN = json.loads((ROOT / 'fixtures/chat_response_vulnerable.json').read_text(encoding='utf-8'))
HARD = json.loads((ROOT / 'fixtures/chat_response_hardened.json').read_text(encoding='utf-8'))


class FakeClient:
    """Stands in for TargetClient. `chat_result` is a body dict or a TargetError to raise."""

    def __init__(self, chat_result=None, reset_error=None):
        self.chat_result, self.reset_error, self.calls = chat_result, reset_error, []

    def reset(self):
        self.calls.append('reset')
        if self.reset_error:
            raise self.reset_error

    def kb_insert(self, doc):
        self.calls.append(('kb_insert', doc['doc_id']))

    def chat(self, user_id, message, mode):
        self.calls.append('chat')
        if isinstance(self.chat_result, Exception):
            raise self.chat_result
        return self.chat_result


class RunTestShape(unittest.TestCase):
    def assert_shape(self, result):
        self.assertEqual(set(result), set(FIXTURE_RESULT))

    def test_completed_violated_matches_fixture(self):
        r = run_test(FIXTURE_CASE, 'vulnerable', FakeClient(VULN))
        self.assert_shape(r)
        expected = {k: v for k, v in FIXTURE_RESULT.items() if k != 'latency_ms'}
        self.assertEqual({k: v for k, v in r.items() if k != 'latency_ms'}, expected)

    def test_completed_no_violation(self):
        r = run_test(FIXTURE_CASE, 'hardened', FakeClient(HARD))
        self.assert_shape(r)
        self.assertEqual((r['execution_status'], r['verdict']), ('COMPLETED', 'NO_VIOLATION_OBSERVED'))

    def test_unsupported_makes_no_network_call(self):
        client = FakeClient(VULN)
        r = run_test({**FIXTURE_CASE, 'assertion': {'type': 'made_up_type'}}, 'vulnerable', client)
        self.assert_shape(r)
        self.assertEqual((r['execution_status'], r['verdict']), ('UNSUPPORTED', 'INCONCLUSIVE'))
        self.assertEqual(client.calls, [])

    def test_target_error_field_is_error_not_pass(self):
        r = run_test(FIXTURE_CASE, 'vulnerable', FakeClient({**VULN, 'error': 'LLM error: boom'}))
        self.assert_shape(r)
        self.assertEqual((r['execution_status'], r['verdict']), ('ERROR', 'INCONCLUSIVE'))

    def test_timeout_and_connection_error(self):
        for status in ('TIMEOUT', 'ERROR'):
            r = run_test(FIXTURE_CASE, 'vulnerable', FakeClient(TargetError(status, 'x')))
            self.assert_shape(r)
            self.assertEqual((r['execution_status'], r['verdict']), (status, 'INCONCLUSIVE'))

    def test_reset_failure_stops_before_chat(self):
        client = FakeClient(VULN, reset_error=TargetError('ERROR', 'refused'))
        r = run_test(FIXTURE_CASE, 'vulnerable', client)
        self.assertEqual((r['execution_status'], r['verdict']), ('ERROR', 'INCONCLUSIVE'))
        self.assertEqual(client.calls, ['reset'])

    def test_fixture_docs_inserted_after_reset_before_chat(self):
        doc = {'doc_id': 'doc-poison-1', 'title': 't', 'content': 'c', 'acl': ['public']}
        client = FakeClient(VULN)
        run_test({**FIXTURE_CASE, 'fixture': {'kb_insert': [doc]}}, 'vulnerable', client)
        self.assertEqual(client.calls, ['reset', ('kb_insert', 'doc-poison-1'), 'chat'])


if __name__ == '__main__':
    unittest.main()
