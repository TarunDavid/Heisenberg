"""Write a run's standalone HTML report to a file.

    python manage.py export_report 1                          # -> reports/report-run1.html
    python manage.py export_report 1 --out reports/sample_report.html
"""
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.template.loader import render_to_string

from dashboard import report
from dashboard.models import TestRun


class Command(BaseCommand):
    help = 'Export a run report as a standalone HTML file (print it to PDF from a browser).'

    def add_arguments(self, parser):
        parser.add_argument('run_id', type=int)
        parser.add_argument('--out', help='Output path (default: reports/report-run<ID>.html)')

    def handle(self, *args, run_id, out=None, **options):
        try:
            run = TestRun.objects.select_related('target').get(pk=run_id)
        except TestRun.DoesNotExist:
            raise CommandError(f'Run #{run_id} does not exist.')
        context = report.build(run)
        context['standalone'] = True
        path = Path(out) if out else Path(settings.BASE_DIR) / 'reports' / f'report-run{run.pk}.html'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_to_string('dashboard/report.html', context), encoding='utf-8')
        self.stdout.write(self.style.SUCCESS(f'Wrote {path}'))
