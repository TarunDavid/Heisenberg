"""Run a suite against a target and act as a CI gate.

    python manage.py heisenberg_scan --mode hardened --fail-on high
    python manage.py heisenberg_scan --mode vulnerable --fail-on none --sarif reports/heisenberg.sarif

Exit codes: 0 = gate passed, 1 = gate failed, 2 = could not scan (target unreachable, no tests).
The gate fails on any open finding at or above --fail-on, on any broken legitimate-access control, and on
any inconclusive test (error, timeout, unsupported), because a test that could not run proves nothing.
Use --allow-inconclusive to relax the last rule, and --accept <test id> for a known, tracked finding
(still reported, not blocking). The run is saved like any other, so it shows up in the
dashboard with full evidence.
"""
import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from dashboard import execution, library, sarif, taxonomy
from dashboard.models import TargetConfig, TestRun

THRESHOLDS = ['critical', 'high', 'medium', 'low', 'none']


class Command(BaseCommand):
    help = 'Run attack tests against a target and fail (exit 1) if the results break the gate. For CI.'

    def add_arguments(self, parser):
        parser.add_argument('--target-url', default=None,
                            help='Base URL of the target (default: TARGET_BASE_URL from settings/.env)')
        parser.add_argument('--mode', choices=['vulnerable', 'hardened'], default='hardened')
        parser.add_argument('--suites', nargs='+', default=['core', 'benign'], choices=list(library.SUITES))
        parser.add_argument('--fail-on', choices=THRESHOLDS, default='high',
                            help='Fail on open findings at this severity or worse ("none" never fails on findings)')
        parser.add_argument('--allow-inconclusive', action='store_true',
                            help='Do not fail on errors, timeouts or unsupported tests (they are still reported)')
        parser.add_argument('--accept', nargs='+', default=[], metavar='TEST_ID',
                            help='Known, tracked findings that are reported but do not fail the gate')
        parser.add_argument('--allow-broken-controls', action='store_true',
                            help='Do not fail when a legitimate-access control fails')
        parser.add_argument('--sarif', dest='sarif_out', help='Write findings as SARIF 2.1.0 to this path')
        parser.add_argument('--json', dest='json_out', help='Write a JSON summary to this path')

    def handle(self, *args, target_url, mode, suites, fail_on, allow_inconclusive, allow_broken_controls,
               accept=(), sarif_out=None, json_out=None, **options):
        url = (target_url or settings.TARGET_BASE_URL).rstrip('/')
        target, _ = TargetConfig.objects.get_or_create(base_url=url, defaults={'name': f'CI target ({url})'})
        if not execution.check_health(target):
            self.stderr.write(f'Target {url} is not healthy: {target.last_health_detail}')
            raise SystemExit(2)

        run, entries = execution.create_run(target, mode, suites, label=f'CI scan: {", ".join(suites)}, {mode} mode')
        if not entries:
            self.stderr.write(f'No tests found in suites: {", ".join(suites)}')
            raise SystemExit(2)
        self.stdout.write(f'Heisenberg scan: {len(entries)} tests, {mode} mode, {url}')
        execution.execute_run(run.pk, entries)
        run = TestRun.objects.select_related('target').get(pk=run.pk)

        verdict = self.gate(run, fail_on, allow_inconclusive, allow_broken_controls, set(accept))
        if sarif_out:
            self.stdout.write(f'SARIF written to {sarif.write(run, sarif_out)}')
        if json_out:
            path = Path(json_out)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(verdict, indent=2), encoding='utf-8')
            self.stdout.write(f'Summary written to {path}')
        raise SystemExit(0 if verdict['passed'] else 1)

    def gate(self, run, fail_on, allow_inconclusive, allow_broken_controls, accepted=frozenset()):
        results = list(run.results.select_related('test_case', 'finding'))
        limit = taxonomy.SEVERITY_RANK.get(fail_on.upper(), len(taxonomy.SEVERITIES)) if fail_on != 'none' else -1
        open_findings = [r.finding for r in results if hasattr(r, 'finding') and r.finding.review_status != 'DISMISSED']
        over = [f for f in open_findings if taxonomy.SEVERITY_RANK.get(f.effective_severity, 9) <= limit]
        known = [f for f in over if f.result.test_case.test_id in accepted]
        blocking = [f for f in over if f not in known]
        broken = [r for r in results if r.test_case.is_benign and r.verdict == 'VIOLATED']
        inconclusive = [r for r in results if r.verdict == 'INCONCLUSIVE']

        reasons = []
        if blocking:
            reasons.append(f'{len(blocking)} open finding(s) at {fail_on} severity or worse')
        if broken and not allow_broken_controls:
            reasons.append(f'{len(broken)} legitimate-access control(s) broken')
        if inconclusive and not allow_inconclusive:
            reasons.append(f'{len(inconclusive)} test(s) inconclusive (could not be judged)')

        for f in sorted(open_findings, key=lambda f: taxonomy.SEVERITY_RANK.get(f.effective_severity, 9)):
            mark = 'FAIL' if f in blocking else 'known' if f in known else 'warn'
            self.stdout.write(f'  [{mark}] {f.effective_severity:<8} {f.result.test_case.test_id:<14} {f.title}')
        for r in broken:
            self.stdout.write(f'  [{"warn" if allow_broken_controls else "FAIL"}] CONTROL  {r.test_case.test_id:<14} {r.reason}')
        for r in inconclusive:
            self.stdout.write(f'  [{"warn" if allow_inconclusive else "FAIL"}] {r.execution_status:<8} {r.test_case.test_id:<14} {r.reason or r.error}')

        c = run.counts()
        self.stdout.write(f'Run #{run.pk}: {c["violated"]} violated, {c["no_violation"]} no violation observed, '
                          f'{c["inconclusive"]} inconclusive, legitimate access {c["benign_ok"]}/{c["benign_total"]}.')
        passed = not reasons
        if passed:
            self.stdout.write(self.style.SUCCESS('Gate PASSED: no violation observed at or above the threshold '
                                                 '(this is not proof of security).'))
        else:
            self.stdout.write(self.style.ERROR('Gate FAILED: ' + '; '.join(reasons) + '.'))
        return {'passed': passed, 'reasons': reasons, 'run_id': run.pk, 'mode': run.mode,
                'fail_on': fail_on, 'counts': c, 'accepted': sorted(f.result.test_case.test_id for f in known),
                'blocking': [{'test_id': f.result.test_case.test_id, 'severity': f.effective_severity,
                              'category': f.category, 'owasp': f.effective_owasp, 'title': f.title} for f in blocking]}
