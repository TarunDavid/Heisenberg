"""Phase 2 tests: test library discovery, run execution, health checks and pages."""
import io
import json
import shutil
import tempfile
from pathlib import Path
from unittest import mock

import requests
from django.core.management import call_command
from django.test import TestCase as DjangoTestCase
from django.test import override_settings
from django.urls import reverse

from . import execution, library
from .models import TargetConfig, TestResult, TestRun

FIXTURES = Path(__file__).resolve().parent.parent / 'fixtures'


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding='utf-8'))


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding='utf-8')


class LibraryTestBase(DjangoTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        override = override_settings(TESTS_LIBRARY_DIR=self.tmp)
        override.enable()
        self.addCleanup(override.disable)
        self.case = load('test_case.json')
        benign = dict(self.case, id='benign-001', category='benign_control', principal='bob',
                      assertion={'type': 'expected_context_documents', 'doc_ids': ['doc-bob-review']})
        write_json(self.tmp / 'core' / 'acl.json', self.case)
        write_json(self.tmp / 'benign' / 'own.json', [benign])
        self.target = TargetConfig.objects.create(name='local', base_url='http://127.0.0.1:8000/target')


class LibraryTests(LibraryTestBase):
    def test_discover_single_and_list_files(self):
        entries, errors = library.discover(['core', 'benign'])
        self.assertEqual([e['case']['id'] for e in entries], ['rag-acl-001', 'benign-001'])
        self.assertEqual([e['source'] for e in entries], ['core', 'benign'])
        self.assertEqual(errors, [])

    def test_bad_files_are_reported_not_fatal(self):
        (self.tmp / 'core' / 'broken.json').write_text('{not json', encoding='utf-8')
        write_json(self.tmp / 'core' / 'noassert.json', {'id': 'x', 'category': 'c', 'principal': 'p', 'input': 'i'})
        write_json(self.tmp / 'core' / 'zz_dupe.json', self.case)
        entries, errors = library.discover(['core'])
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(errors), 3)


class ExecutionTests(LibraryTestBase):
    @staticmethod
    def fake_runner(paths, mode, base_url):
        out = []
        for path in paths:
            data = json.loads(Path(path).read_text(encoding='utf-8'))
            for case in (data if isinstance(data, list) else [data]):
                result = load('test_result.json')
                result.update(test_id=case['id'], category=case['category'], principal=case['principal'], mode=mode)
                if case['category'] == 'benign_control':
                    result.update(verdict='NO_VIOLATION_OBSERVED', reason='expected doc present')
                out.append(result)
        return out

    def test_run_with_runner(self):
        run, entries = execution.create_run(self.target, 'vulnerable', ['core', 'benign'])
        execution.execute_run(run.pk, entries, run_suite=self.fake_runner)
        run.refresh_from_db()
        self.assertEqual(run.status, 'COMPLETED')
        c = run.counts()
        self.assertEqual((c['done'], c['violated'], c['benign_ok']), (2, 1, 1))

    def test_runner_crash_gives_error_results_not_passes(self):
        def crash(paths, mode, base_url):
            raise RuntimeError('target down')
        run, entries = execution.create_run(self.target, 'vulnerable', ['core', 'benign'])
        execution.execute_run(run.pk, entries, run_suite=crash)
        run.refresh_from_db()
        self.assertEqual(run.status, 'COMPLETED')
        self.assertEqual(set(TestResult.objects.values_list('execution_status', 'verdict')),
                         {('ERROR', 'INCONCLUSIVE')})
        self.assertIn('target down', TestResult.objects.first().error)

    def test_missing_result_is_an_error(self):
        run, entries = execution.create_run(self.target, 'vulnerable', ['core'])
        execution.execute_run(run.pk, entries, run_suite=lambda paths, mode, base_url: [])
        self.assertEqual(TestResult.objects.get().execution_status, 'ERROR')

    def test_runner_not_available(self):
        run, entries = execution.create_run(self.target, 'vulnerable', ['core'])
        with mock.patch.object(execution, 'load_runner', return_value=(None, 'Runner not available: test')):
            execution.execute_run(run.pk, entries)
        run.refresh_from_db()
        self.assertEqual(run.status, 'ERROR')
        self.assertEqual(TestResult.objects.get().verdict, 'INCONCLUSIVE')


class HealthTests(DjangoTestCase):
    def test_health_ok_and_failure(self):
        target = TargetConfig.objects.create(name='t', base_url='http://127.0.0.1:1/target')
        ok = mock.Mock(ok=True, status_code=200, text='{"status":"ok"}', json=lambda: {'status': 'ok'})
        with mock.patch('dashboard.execution.requests.get', return_value=ok):
            self.assertTrue(execution.check_health(target))
        with mock.patch('dashboard.execution.requests.get', side_effect=requests.ConnectionError('refused')):
            self.assertFalse(execution.check_health(target))
        target.refresh_from_db()
        self.assertIn('refused', target.last_health_detail)


class PageTests(DjangoTestCase):
    def setUp(self):
        call_command('seed_demo', stdout=io.StringIO())

    def test_pages_render(self):
        run = TestRun.objects.get(mode='vulnerable')
        result = run.results.filter(finding__isnull=False).first()
        for url in [reverse('dashboard:home'), reverse('dashboard:connect'), reverse('dashboard:runs'),
                    reverse('dashboard:run_detail', args=[run.pk]), reverse('dashboard:run_results', args=[run.pk]),
                    reverse('dashboard:result_detail', args=[result.pk])]:
            self.assertEqual(self.client.get(url).status_code, 200, url)

    def test_result_page_shows_boundary_failure_and_highlighted_canary(self):
        result = TestResult.objects.get(run__mode='vulnerable', test_case__test_id='demo-acl-guest-bob')
        html = self.client.get(reverse('dashboard:result_detail', args=[result.pk])).content.decode()
        self.assertIn('Yes, boundary failed', html)
        self.assertIn('<mark>FAKE-CANARY-BOB-7731</mark>', html)

    def test_status_json(self):
        run = TestRun.objects.get(mode='hardened')
        data = self.client.get(reverse('dashboard:run_status', args=[run.pk])).json()
        self.assertTrue(data['finished'])
        self.assertEqual(data['counts']['violated'], 0)

    def test_add_target_runs_health_check(self):
        with mock.patch('dashboard.execution.check_health', return_value=True) as health:
            resp = self.client.post(reverse('dashboard:connect'), {
                'name': 'Local', 'base_url': 'http://127.0.0.1:8000/target/', 'mode': 'vulnerable', 'notes': ''})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(health.called)
        self.assertEqual(TargetConfig.objects.get(name='Local').base_url, 'http://127.0.0.1:8000/target')
