"""CI gate (heisenberg_scan) and SARIF export."""
import io
import json
import tempfile
from pathlib import Path

from django.core.management import call_command
from django.test import LiveServerTestCase
from django.test import TestCase as DjangoTestCase
from django.urls import reverse

from . import sarif
from .models import TestRun


def scan(**options):
    out = io.StringIO()
    try:
        call_command('heisenberg_scan', stdout=out, stderr=out, **options)
    except SystemExit as exc:
        return exc.code, out.getvalue()
    return None, out.getvalue()


class ScanGateTests(LiveServerTestCase):
    host = '127.0.0.1'  # 'localhost' costs ~1 s per request on Windows (IPv6 first)

    def test_hardened_passes_and_vulnerable_fails(self):
        url = self.live_server_url + '/target'
        code, out = scan(target_url=url, mode='hardened', fail_on='high')
        self.assertEqual(code, 0, out)
        self.assertIn('Gate PASSED', out)
        with tempfile.TemporaryDirectory() as tmp:
            code, out = scan(target_url=url, mode='vulnerable', fail_on='high', suites=['core'],
                             sarif_out=str(Path(tmp) / 'r.sarif'), json_out=str(Path(tmp) / 'r.json'))
            self.assertEqual(code, 1, out)
            self.assertIn('Gate FAILED', out)
            summary = json.loads((Path(tmp) / 'r.json').read_text(encoding='utf-8'))
            report = json.loads((Path(tmp) / 'r.sarif').read_text(encoding='utf-8'))
        self.assertFalse(summary['passed'])
        self.assertTrue(all(b['severity'] in ('CRITICAL', 'HIGH') for b in summary['blocking']))
        self.assertEqual(report['version'], '2.1.0')
        vulnerable = TestRun.objects.filter(mode='vulnerable').get()
        self.assertEqual(len(report['runs'][0]['results']), vulnerable.counts()['violated'])
        self.assertEqual(TestRun.objects.count(), 2)  # scans are saved and visible in the dashboard

    def test_fail_on_none_reports_without_failing(self):
        code, out = scan(target_url=self.live_server_url + '/target', mode='vulnerable', fail_on='none',
                         suites=['benign'])
        self.assertEqual(code, 0, out)

    def test_unreachable_target_is_exit_2(self):
        code, out = scan(target_url='http://127.0.0.1:9/target')
        self.assertEqual(code, 2)
        self.assertIn('not healthy', out)


class AcceptListTests(DjangoTestCase):
    """--accept: a known, tracked finding is reported but does not block the gate."""

    def test_accepted_findings_do_not_block(self):
        from .management.commands.heisenberg_scan import Command
        call_command('seed_demo', stdout=io.StringIO())
        run = TestRun.objects.get(mode='vulnerable')
        cmd = Command(stdout=io.StringIO())
        blocked = cmd.gate(run, 'critical', True, False)
        self.assertFalse(blocked['passed'])
        accepted = {b['test_id'] for b in blocked['blocking']}
        verdict = cmd.gate(run, 'critical', True, False, accepted)
        self.assertTrue(verdict['passed'], verdict['reasons'])
        self.assertEqual(set(verdict['accepted']), accepted)
        self.assertIn('[known]', cmd.stdout.getvalue())


class SarifTests(DjangoTestCase):
    def setUp(self):
        call_command('seed_demo', stdout=io.StringIO())
        self.run = TestRun.objects.get(mode='vulnerable')

    def test_structure(self):
        doc = sarif.build(self.run)
        run = doc['runs'][0]
        rule_ids = [r['id'] for r in run['tool']['driver']['rules']]
        self.assertEqual(doc['version'], '2.1.0')
        self.assertEqual(len(run['results']), 8)
        for result in run['results']:
            self.assertEqual(rule_ids[result['ruleIndex']], result['ruleId'])
            self.assertIn(result['level'], ('error', 'warning', 'note'))
            self.assertTrue(result['locations'][0]['physicalLocation']['artifactLocation']['uri'])
        acl = next(r for r in run['results'] if r['properties']['testId'] == 'demo-acl-guest-bob')
        self.assertIn('doc-bob-review', acl['message']['text'])
        self.assertIn('OWASP-LLM08', run['tool']['driver']['rules'][acl['ruleIndex']]['properties']['tags'])

    def test_dismissed_findings_are_left_out(self):
        finding = self.run.results.get(test_case__test_id='demo-acl-guest-bob').finding
        self.client.post(reverse('dashboard:finding_review', args=[finding.pk]),
                         {'decision': 'DISMISSED', 'reviewer': 'Dev B', 'note': 'Accepted for demo'})
        self.assertEqual(len(sarif.build(self.run)['runs'][0]['results']), 7)

    def test_download(self):
        resp = self.client.get(reverse('dashboard:run_sarif', args=[self.run.pk]))
        self.assertIn('attachment;', resp['Content-Disposition'])
        self.assertEqual(json.loads(resp.content)['version'], '2.1.0')
