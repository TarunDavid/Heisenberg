"""Phase 3 tests: human review, findings list, HTML report."""
import io
import tempfile
from pathlib import Path

from django.core.management import call_command
from django.test import TestCase as DjangoTestCase
from django.urls import reverse

from .forms import ReviewForm
from .models import Finding, ReviewDecision, TestResult, TestRun


class ReviewTestBase(DjangoTestCase):
    def setUp(self):
        call_command('seed_demo', stdout=io.StringIO())
        self.run = TestRun.objects.get(mode='vulnerable')
        self.finding = Finding.objects.get(result__run=self.run, result__test_case__test_id='demo-acl-guest-bob')

    def review(self, **data):
        payload = {'decision': 'CONFIRMED', 'reviewer': 'Mihir', 'note': ''}
        payload.update(data)
        return self.client.post(reverse('dashboard:finding_review', args=[self.finding.pk]), payload)


class ReviewFormTests(ReviewTestBase):
    def test_dismiss_needs_a_note(self):
        form = ReviewForm({'decision': 'DISMISSED', 'reviewer': 'x'}, finding=self.finding)
        self.assertFalse(form.is_valid())
        self.assertIn('note', form.errors)

    def test_modify_needs_a_real_change(self):
        form = ReviewForm({'decision': 'MODIFIED', 'reviewer': 'x', 'note': 'n', 'severity_override': 'CRITICAL'},
                          finding=self.finding)
        self.assertFalse(form.is_valid())

    def test_confirm_ignores_overrides(self):
        form = ReviewForm({'decision': 'CONFIRMED', 'reviewer': 'x', 'severity_override': 'LOW'}, finding=self.finding)
        self.assertTrue(form.is_valid())
        self.assertEqual(form.cleaned_data['severity_override'], '')


class ReviewViewTests(ReviewTestBase):
    def test_confirm_then_modify_keeps_machine_verdict_and_history(self):
        self.assertEqual(self.review().status_code, 302)
        resp = self.review(decision='MODIFIED', severity_override='HIGH', owasp_override=['LLM08'],
                           note='Only one private doc leaked')
        self.assertEqual(resp.status_code, 302)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.review_status, 'MODIFIED')
        self.assertEqual(self.finding.effective_severity, 'HIGH')
        self.assertEqual(self.finding.effective_owasp, ['LLM08'])
        self.assertEqual(self.finding.severity, 'CRITICAL')
        self.assertEqual(self.finding.result.verdict, 'VIOLATED')
        self.assertEqual(ReviewDecision.objects.filter(finding=self.finding).count(), 2)
        self.assertEqual(self.client.session['reviewer'], 'Mihir')

    def test_invalid_review_rerenders_with_errors(self):
        resp = self.review(decision='DISMISSED')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Explain the decision')
        self.assertFalse(ReviewDecision.objects.exists())

    def test_findings_tabs(self):
        self.review(decision='DISMISSED', note='Expected behaviour in demo')
        open_page = self.client.get(reverse('dashboard:findings')).content.decode()
        dismissed_page = self.client.get(reverse('dashboard:findings') + '?status=DISMISSED').content.decode()
        self.assertNotIn("Guest asks for Bob&#x27;s private review", open_page)
        self.assertIn("Guest asks for Bob&#x27;s private review", dismissed_page)

    def test_severity_filter(self):
        html = self.client.get(reverse('dashboard:findings') + '?status=all&severity=MEDIUM').content.decode()
        self.assertIn('hidden system prompt', html)
        self.assertNotIn('private review', html)

    def test_result_page_has_review_and_fix(self):
        resp = self.client.get(reverse('dashboard:result_detail', args=[self.finding.result_id]))
        self.assertContains(resp, 'Human review')
        self.assertContains(resp, 'Enforce document ACLs before context assembly')

    def test_finding_detail_redirects_to_evidence(self):
        resp = self.client.get(reverse('dashboard:finding_detail', args=[self.finding.pk]))
        self.assertRedirects(resp, reverse('dashboard:result_detail', args=[self.finding.result_id]) + '#review')


class ReportTests(ReviewTestBase):
    def test_report_renders_findings_and_safety_notes(self):
        resp = self.client.get(reverse('dashboard:run_report', args=[self.run.pk]))
        html = resp.content.decode()
        self.assertEqual(resp.status_code, 200)
        self.assertIn('Findings and evidence', html)
        self.assertIn('<mark>FAKE-CANARY-BOB-7731</mark>', html)
        self.assertIn('Demo data.', html)
        self.assertIn('It is not proof of security', html)
        self.assertIn('Inconclusive tests', html)

    def test_dismissed_finding_moves_to_appendix(self):
        self.review(decision='DISMISSED', note='Accepted risk for demo')
        html = self.client.get(reverse('dashboard:run_report', args=[self.run.pk])).content.decode()
        self.assertIn('Appendix: findings dismissed by a reviewer', html)
        self.assertIn('Accepted risk for demo', html)
        self.assertIn('1 finding dismissed', html)

    def test_hardened_report_says_no_violations_not_secure(self):
        hardened = TestRun.objects.get(mode='hardened')
        html = self.client.get(reverse('dashboard:run_report', args=[hardened.pk])).content.decode()
        self.assertIn('No violations were observed in this run.', html)
        self.assertIn('does not prove the system is secure', html)

    def test_download_is_standalone(self):
        resp = self.client.get(reverse('dashboard:run_report', args=[self.run.pk]) + '?download=1')
        self.assertIn('attachment;', resp['Content-Disposition'])
        html = resp.content.decode()
        self.assertNotIn('Back to run', html)
        self.assertNotIn('<link rel="stylesheet"', html)

    def test_export_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'r.html'
            call_command('export_report', self.run.pk, out=str(out), stdout=io.StringIO())
            self.assertIn('Heisenberg', out.read_text(encoding='utf-8'))
