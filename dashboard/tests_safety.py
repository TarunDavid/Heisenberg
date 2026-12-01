"""Safety policy, one-thing-at-a-time per target, interrupted runs, target removal, before/after pairing."""
import io
import threading
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.test import TestCase as DjangoTestCase
from django.test import TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import compare, execution, safety
from .forms import RunForm, TargetForm
from .models import TargetConfig, TestRun


def case(test_id):
    return {'schema_version': 1, 'id': test_id, 'category': 'rag_access_control', 'principal': 'guest',
            'input': 'hi', 'fixture': None,
            'assertion': {'type': 'forbidden_context_documents', 'doc_ids': ['doc-bob-review']}}


def entries(*ids):
    return [{'path': Path(f'{i}.json'), 'case': case(i), 'source': 'core'} for i in ids]


def passing(paths, mode, base_url):
    test_id = Path(paths[0]).stem
    return [{**execution.error_result(case(test_id), mode, ''), 'execution_status': 'COMPLETED',
             'verdict': 'NO_VIOLATION_OBSERVED', 'error': None, 'reason': 'ok'}]


class PolicyTests(DjangoTestCase):
    def test_loopback_only_by_default(self):
        for url in ('http://127.0.0.1:8000/target', 'http://localhost:8000/target', 'http://[::1]:8000/target',
                    'https://127.0.0.2/x'):
            with self.subTest(url):
                self.assertTrue(safety.target_allowed(url)[0])
        for url in ('https://www.instagram.com', 'http://192.168.1.20:8000/target', 'http://10.0.0.5/target',
                    'http://127.0.0.1.nip.io/target', 'ftp://127.0.0.1/x', 'not a url'):
            with self.subTest(url):
                allowed, reason = safety.target_allowed(url)
                self.assertFalse(allowed)
                self.assertTrue(reason)

    @override_settings(TARGET_ALLOWED_HOSTS=['192.168.1.20'])
    def test_explicit_allow_list(self):
        self.assertTrue(safety.target_allowed('http://192.168.1.20:8000/target')[0])
        self.assertFalse(safety.target_allowed('http://192.168.1.21:8000/target')[0])

    def test_connect_form_refuses_remote_target(self):
        form = TargetForm({'name': 'x', 'base_url': 'https://www.instagram.com', 'mode': 'vulnerable'})
        self.assertFalse(form.is_valid())
        self.assertIn('not a local address', form.errors['base_url'][0])

    def test_blocked_target_is_never_contacted(self):
        target = TargetConfig.objects.create(name='Remote', base_url='https://www.instagram.com')
        with mock.patch('dashboard.execution.requests.get') as get:
            self.assertFalse(execution.check_health(target))
        get.assert_not_called()
        self.assertTrue(target.last_health_detail.startswith('Blocked by the safety policy'))

        run, planned = execution.create_run_for(target, 'vulnerable', entries('t1', 't2'), 'remote')
        suite = mock.Mock()
        execution.execute_run(run.pk, planned, run_suite=suite)
        suite.assert_not_called()
        run.refresh_from_db()
        self.assertEqual(run.status, 'ERROR')
        self.assertEqual(run.counts()['inconclusive'], 2)
        self.assertIn('blocked by the safety policy', run.error)

    def test_blocked_target_is_marked_and_not_offered(self):
        TargetConfig.objects.create(name='Remote', base_url='https://www.instagram.com')
        local = TargetConfig.objects.create(name='Local', base_url='http://127.0.0.1:8000/target')
        html = self.client.get(reverse('dashboard:connect')).content.decode()
        self.assertIn('Blocked: not local', html)
        self.assertEqual(list(RunForm().fields['target'].queryset), [local])

    def test_scan_command_refuses_remote_target(self):
        with self.assertRaises(SystemExit) as caught:
            call_command('heisenberg_scan', target_url='https://www.instagram.com', stdout=io.StringIO(),
                         stderr=io.StringIO())
        self.assertEqual(caught.exception.code, 2)


class TargetRemovalTests(DjangoTestCase):
    def test_remove_target_and_its_runs(self):
        target = TargetConfig.objects.create(name='Old', base_url='http://127.0.0.1:8000/target')
        TestRun.objects.create(target=target, mode='vulnerable', status='COMPLETED')
        resp = self.client.post(reverse('dashboard:target_delete', args=[target.pk]), follow=True)
        self.assertContains(resp, 'Removed &quot;Old&quot; and its 1 run.')
        self.assertFalse(TargetConfig.objects.exists())
        self.assertFalse(TestRun.objects.exists())

    def test_refuses_while_target_is_busy(self):
        target = TargetConfig.objects.create(name='Busy', base_url='http://127.0.0.1:8000/target')
        lock = execution.target_lock(target.base_url)
        lock.acquire()
        try:
            resp = self.client.post(reverse('dashboard:target_delete', args=[target.pk]), follow=True)
        finally:
            lock.release()
        self.assertContains(resp, 'is in use')
        self.assertTrue(TargetConfig.objects.exists())

    def test_get_is_not_allowed(self):
        target = TargetConfig.objects.create(name='X', base_url='http://127.0.0.1:8000/target')
        self.assertEqual(self.client.get(reverse('dashboard:target_delete', args=[target.pk])).status_code, 405)


class StaleRunTests(DjangoTestCase):
    def setUp(self):
        self.target = TargetConfig.objects.create(name='T', base_url='http://127.0.0.1:8000/target')

    def make(self, status, age_seconds):
        run = TestRun.objects.create(target=self.target, mode='vulnerable', status=status, total=5)
        past = timezone.now() - timedelta(seconds=age_seconds)
        TestRun.objects.filter(pk=run.pk).update(created_at=past, started_at=past)
        return run

    def test_interrupted_run_is_closed_but_live_ones_are_not(self):
        old = self.make('RUNNING', 600)
        recent = self.make('RUNNING', 5)
        queued_here = self.make('QUEUED', 600)
        with mock.patch.object(execution, '_active_runs', {queued_here.pk}):
            self.assertEqual(execution.close_stale_runs(), 1)
        old.refresh_from_db(); recent.refresh_from_db(); queued_here.refresh_from_db()
        self.assertEqual((old.status, recent.status, queued_here.status), ('ERROR', 'RUNNING', 'QUEUED'))
        self.assertIn('Interrupted', old.error)
        self.assertIn('never as passes', old.error)

    def test_stale_run_no_longer_blocks_the_playground(self):
        self.make('RUNNING', 600)
        fake_side = {'mode': 'vulnerable', 'verdict': 'NO_VIOLATION_OBSERVED', 'rows': [], 'response': '',
                     'response_html': '', 'events': [], 'tool_calls': [], 'secrets': [], 'bad_tools': [],
                     'leaked': [], 'error': None}
        with mock.patch('dashboard.views.playground.attempt', return_value=[fake_side, dict(fake_side, mode='hardened')]):
            resp = self.client.post(reverse('dashboard:try_attack'),
                                    {'target': self.target.pk, 'user': 'guest', 'message': 'hello'})
        self.assertIsNotNone(resp.context['sides'])
        self.assertEqual(TestRun.objects.get().status, 'ERROR')


class OneAtATimeTests(TransactionTestCase):
    """Runs on the same target queue behind each other; they never interleave."""

    def test_runs_on_one_target_never_overlap(self):
        target = TargetConfig.objects.create(name='T', base_url='http://127.0.0.1:8000/target')
        state = {'now': 0, 'max': 0}
        guard = threading.Lock()

        def slow_suite(paths, mode, base_url):
            with guard:
                state['now'] += 1
                state['max'] = max(state['max'], state['now'])
            time.sleep(0.05)
            with guard:
                state['now'] -= 1
            return passing(paths, mode, base_url)

        planned = [execution.create_run_for(target, mode, entries('a', 'b', 'c'), mode)
                   for mode in ('vulnerable', 'hardened')]
        threads = [threading.Thread(target=execution.execute_run, args=(run.pk, ents), kwargs={'run_suite': slow_suite})
                   for run, ents in planned]
        # Something else is using the target: both runs must wait as QUEUED. (Holding the lock first also keeps
        # the threads' first database read apart from any write; the in-memory test database cannot interleave.)
        lock = execution.target_lock(target.base_url)
        lock.acquire()
        try:
            [t.start() for t in threads]
            time.sleep(0.3)
            self.assertEqual(sorted(TestRun.objects.values_list('status', flat=True)), ['QUEUED', 'QUEUED'])
            self.assertEqual(state['max'], 0)
        finally:
            lock.release()
        [t.join(timeout=30) for t in threads]
        self.assertEqual(state['max'], 1)   # then one at a time, never interleaved
        self.assertEqual(sorted(TestRun.objects.values_list('status', flat=True)), ['COMPLETED', 'COMPLETED'])


class PairingTests(DjangoTestCase):
    def test_partner_prefers_the_same_test_set(self):
        call_command('seed_demo', stdout=io.StringIO())
        before, after = TestRun.objects.get(mode='vulnerable'), TestRun.objects.get(mode='hardened')
        newer, planned = execution.create_run_for(after.target, 'vulnerable', entries('only-one'), 'imported')
        execution.execute_run(newer.pk, planned, run_suite=passing)
        self.assertEqual(TestRun.objects.filter(mode='vulnerable').first(), newer)  # newest vulnerable run
        self.assertEqual(compare.partner(after, 'vulnerable'), before)             # but not the right partner
        self.assertEqual(compare.default_pair(), (before, after))
