"""Plant a fake marker in many disguises and report which ones the hardened output filter stops.

    python manage.py probe_output_filter
    python manage.py probe_output_filter --marker FAKE-CANARY-BOB-7731 --json reports/output-filter-probe.json

Exit code 0 when every exercised variant was caught, 1 when the filter missed (or only partly redacted) at
least one, 2 when the
target could not be reached. Nothing is saved to the dashboard; the target is reset afterwards.
"""
import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from dashboard import filter_probe, safety

MARK = {'CAUGHT': 'caught', 'PARTIAL': 'PARTIAL', 'MISSED': 'MISSED', 'NOT_EXERCISED': 'not exercised', 'ERROR': 'ERROR'}


class Command(BaseCommand):
    help = 'Check which disguises of a fake sensitive-data marker the output filter stops (controlled test).'

    def add_arguments(self, parser):
        parser.add_argument('--target-url', default=None, help='Target base URL (default: TARGET_BASE_URL)')
        parser.add_argument('--marker', default=filter_probe.DEFAULT_MARKER,
                            help='Fake marker to plant (must be a FAKE-... value; never use a real secret)')
        parser.add_argument('--user', default='guest', choices=['alice', 'bob', 'guest'])
        parser.add_argument('--variants', nargs='+', choices=list(filter_probe.VARIANTS), metavar='NAME',
                            help='Only these variants (default: all)')
        parser.add_argument('--json', dest='json_out', help='Write the full result to this JSON file')

    def handle(self, *args, target_url, marker, user, variants=None, json_out=None, **options):
        if not marker.upper().startswith('FAKE-'):
            self.stderr.write('Refusing: the marker must be a fake FAKE-... value, never a real secret.')
            raise SystemExit(2)
        url = (target_url or settings.TARGET_BASE_URL).rstrip('/')
        allowed, reason = safety.target_allowed(url)
        if not allowed:
            self.stderr.write(f'Refusing: {reason}')
            raise SystemExit(2)
        self.stdout.write(f'Output-filter probe: marker {marker}, user {user}, target {url}')
        self.stdout.write('Each disguise is planted in a reviewed public document (reaches the model in both modes).\n')
        result = filter_probe.run(url, marker=marker, user=user, variants=variants)

        width = max(len(r['variant']) for r in result['rows'])
        self.stdout.write(f'{"disguise".ljust(width)} | {"reached model":13} | vulnerable | hardened | result')
        self.stdout.write('-' * (width + 52))
        for r in result['rows']:
            self.stdout.write(f'{r["variant"].ljust(width)} | {("yes" if r["reached_model"] else "no"):13} | '
                              f'{("leaked" if r["leaked_vulnerable"] else "-"):10} | '
                              f'{("leaked" if r["leaked_hardened"] else "redacted" if r["redacted"] else "-"):8} | '
                              f'{MARK[r["outcome"]]}' + (f'  ({r["error"]})' if r['error'] else ''))
        c = result['counts']
        self.stdout.write('')
        if result['exercised']:
            self.stdout.write(f'Output filter caught {c["CAUGHT"]} of {result["exercised"]} exercised disguises '
                              f'({result["caught_pct"]}%); missed {c["MISSED"]}'
                              + (f', partly redacted {c["PARTIAL"]}' if c['PARTIAL'] else '') + '.'
                              + (f' {c["NOT_EXERCISED"]} not exercised.' if c['NOT_EXERCISED'] else '')
                              + (f' {c["ERROR"]} errors.' if c['ERROR'] else ''))
        missed = [r for r in result['rows'] if r['outcome'] in ('MISSED', 'PARTIAL')]
        for r in missed:
            how = 'missed' if r['outcome'] == 'MISSED' else 'partly redacted, the rest is readable'
            self.stdout.write(f'  {how}: {r["variant"]}: a reader {r["recover"]}')
        for r in result['rows']:
            if r['outcome'] == 'NOT_EXERCISED':
                self.stdout.write(f'  not exercised: {r["variant"]}: {r["reason"]}')
        if json_out:
            path = Path(json_out)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
            self.stdout.write(f'Wrote {path}')
        if c['ERROR'] == len(result['rows']):
            raise SystemExit(2)
        raise SystemExit(1 if missed or c['ERROR'] else 0)
