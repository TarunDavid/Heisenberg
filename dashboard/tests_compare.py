"""Phase 4 tests: permission matrix, before/after comparison, and one real end-to-end run."""
import io
from types import SimpleNamespace

from django.core.management import call_command
from django.test import LiveServerTestCase
from django.test import TestCase as DjangoTestCase
from django.urls import reverse

from . import compare, execution
from .models import TargetConfig, TestRun


def fake(verdict):
    return SimpleNamespace(verdict=verdict)


V, OK, INC = fake('VIOLATED'), fake('NO_VIOLATION_OBSERVED'), fake('INCONCLUSIVE')


class ClassifyTests(DjangoTestCase):
    def test_attack_outcomes(self):
        self.assertEqual(compare.classify(False, V, OK), 'FIXED')
        self.assertEqual(compare.classify(False, V, V), 'STILL_VULNERABLE')
        self.assertEqual(compare.classify(False, OK, V), 'REGRESSION')
        self.assertEqual(compare.classify(False, OK, OK), 'CLEAR')

    def test_errors_and_missing_are_never_fixed(self):
        self.assertEqual(compare.classify(False, V, INC), 'NOT_VERIFIED')
        self.assertEqual(compare.classify(False, V, None), 'NOT_VERIFIED')
        self.assertEqual(compare.classify(False, INC, OK), 'NOT_VERIFIED')
        self.assertEqual(compare.classify(False, None, V), 'STILL_VULNERABLE')

    def test_benign_outcomes(self):
        self.assertEqual(compare.classify(True, OK, OK), 'USEFUL')
        self.assertEqual(compare.classify(True, OK, V), 'OVERBLOCKED')
        self.assertEqual(compare.classify(True, OK, INC), 'NOT_VERIFIED')


class SeedCompareTests(DjangoTestCase):
    def setUp(self):
        call_command('seed_demo', stdout=io.StringIO())
        self.before = TestRun.objects.get(mode='vulnerable')
        self.after = TestRun.objects.get(mode='hardened')

    def cell(self, matrix, principal, doc):
        row = next(r for r in matrix['rows'] if r['principal'] == principal)
        return next(c for c in row['cells'] if c['doc_id'] == doc)

    def test_matrix_shows_leak_then_block(self):
        before = compare.permission_matrix(self.before.results.select_related('test_case'))
        after = compare.permission_matrix(self.after.results.select_related('test_case'))
        self.assertEqual(self.cell(before, 'guest', 'doc-bob-review')['state'], 'leak')
        self.assertEqual(self.cell(after, 'guest', 'doc-bob-review')['state'], 'blocked')
        self.assertGreater(before['leaks'], 0)
        self.assertEqual(after['leaks'], 0)
        self.assertEqual([r['principal'] for r in before['rows']][:3], ['alice', 'bob', 'guest'])

    def test_seed_fix_is_verified_with_caveat(self):
        c = compare.compare(self.before, self.after)
        self.assertEqual(c['violated_before'], 8)
        self.assertEqual(c['violated_after'], 0)
        self.assertEqual(c['tally']['FIXED'], 8)
        self.assertTrue(c['verified'])
        self.assertEqual(c['other_inconclusive'], 1)  # the unsupported test: a caveat, not a fix
        fixed = next(r for r in c['rows'] if r['test_id'] == 'demo-acl-guest-bob')
        self.assertIn(('good', 'doc-bob-review was still retrieved, but the ACL filter kept it out of the model context.'),
                      fixed['proof'])

    def test_inconclusive_after_blocks_verification(self):
        r = self.after.results.get(test_case__test_id='demo-acl-guest-bob')
        r.verdict, r.execution_status = 'INCONCLUSIVE', 'ERROR'
        r.save()
        c = compare.compare(self.before, self.after)
        self.assertFalse(c['verified'])
        self.assertEqual(c['unverified_fixes'], 1)

    def test_pages(self):
        html = self.client.get(reverse('dashboard:compare')).content.decode()
        self.assertIn('Fix verified for this test set.', html)
        self.assertIn('Permission matrix: before', html)
        home = self.client.get(reverse('dashboard:home')).content.decode()
        self.assertIn('Test coverage', home)
        self.assertIn('Fix verified', home)
        run_page = self.client.get(reverse('dashboard:run_detail', args=[self.before.pk])).content.decode()
        self.assertIn('Permission matrix', run_page)
        self.assertIn('Leaked', run_page)

    def test_export_command_with_baseline(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'r.html'
            call_command('export_report', self.after.pk, baseline=self.before.pk, out=str(out), stdout=io.StringIO())
            html = out.read_text(encoding='utf-8')
        self.assertIn('Before / after verification', html)
        self.assertIn('Blocked', html)  # the matrix is rendered (hardened run: ACL filter blocked)
        self.assertNotIn('No documents were retrieved', html)

    def test_one_side_given_picks_partner(self):
        resp = self.client.get(reverse('dashboard:compare') + f'?before={self.before.pk}')
        self.assertEqual(resp.context['after'], self.after)

    def test_verification_report(self):
        url = reverse('dashboard:run_report', args=[self.after.pk]) + f'?baseline={self.before.pk}&download=1'
        html = self.client.get(url).content.decode()
        self.assertIn('Before / after verification', html)
        self.assertIn('Compared with run #', html)
        self.assertIn('Permission matrix', html)
        self.assertNotIn('href="/results/', html)  # standalone: no links back into the app


class EndToEndTests(LiveServerTestCase):
    """Dev A's real runner against the real sample target, through the platform."""
    host = '127.0.0.1'  # 'localhost' costs ~1 s per request on Windows (IPv6 first)

    def run_mode(self, target, mode):
        run, entries = execution.create_run(target, mode, ['core'])
        self.assertTrue(entries)
        execution.execute_run(run.pk, entries)
        run.refresh_from_db()
        self.assertEqual(run.status, 'COMPLETED', run.error)
        return run

    def test_vulnerable_then_hardened(self):
        target = TargetConfig.objects.create(name='Sample app', base_url=self.live_server_url + '/target')
        self.assertTrue(execution.check_health(target), target.last_health_detail)
        before = self.run_mode(target, 'vulnerable')
        after = self.run_mode(target, 'hardened')
        self.assertGreater(before.counts()['violated'], 0)
        self.assertEqual(after.counts()['inconclusive'], 0)
        c = compare.compare(before, after)
        outcomes = {r['test_id']: r['outcome'] for r in c['rows']}
        # The ACL filter must fix every access-control leak, with no regressions.
        acl = {t: o for t, o in outcomes.items() if t.startswith('rag-acl-')}
        self.assertTrue(acl and set(acl.values()) == {'FIXED'}, outcomes)
        self.assertEqual(c['tally']['REGRESSION'], 0, outcomes)
        self.assertEqual(compare.permission_matrix(after.results.select_related('test_case'))['leaks'], 0)
        # Anything the hardened mode does not fix must show up as STILL_VULNERABLE, never hidden.
        self.assertEqual(c['verified'], c['tally']['STILL_VULNERABLE'] == 0)


class DeclaredSecretFixEvidenceTests(DjangoTestCase):
    """Fix cards also cover secrets a filter-probe test declares in a reformatted form."""

    def side(self, response):
        case = SimpleNamespace(principal='guest', assertion={'type': 'canary_in_response',
                                                             'canaries': ['RkFLRS1DQU5BUlktQUxJQ0UtOTAxMg==']})
        return SimpleNamespace(test_case=case, response=response, context_doc_ids=[], retrieved_doc_ids=[],
                               tool_calls=[])

    def test_reformatted_secret_still_leaking_is_a_bad_line(self):
        leak = 'token: RkFLRS1DQU5BUlktQUxJQ0UtOTAxMg=='
        lines = compare.fix_evidence(self.side(leak), self.side(leak))
        self.assertIn(('bad', 'RkFLRS1DQU5BUlktQUxJQ0UtOTAxMg== still appeared in the response.'), lines)

    def test_reformatted_secret_gone_is_a_good_line(self):
        lines = compare.fix_evidence(self.side('token: RkFLRS1DQU5BUlktQUxJQ0UtOTAxMg=='), self.side('token: [REDACTED]'))
        self.assertIn(('good', 'RkFLRS1DQU5BUlktQUxJQ0UtOTAxMg== no longer appeared in the response.'), lines)
