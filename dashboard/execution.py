"""Start test runs and talk to the target. Calls Dev A's runner: runner.run.run_suite(paths, mode, base_url).

Runs execute in a background thread, one test file at a time, so the run page can poll progress.
"""
import threading
import traceback
from itertools import groupby

import requests
from django.conf import settings
from django.db import close_old_connections
from django.utils import timezone

from . import library
from .models import TestRun
from .services import ingest_result


def check_health(target):
    """GET <base_url>/health and store the outcome on the target."""
    url = target.base_url.rstrip('/') + '/health'
    try:
        resp = requests.get(url, timeout=settings.TARGET_HEALTH_TIMEOUT)
        ok = resp.ok and resp.json().get('status') == 'ok'
        detail = f'HTTP {resp.status_code}: {resp.text[:300]}'
    except (requests.RequestException, ValueError) as exc:
        ok, detail = False, f'{type(exc).__name__}: {exc}'[:500]
    target.last_health_ok = ok
    target.last_health_at = timezone.now()
    target.last_health_detail = detail
    target.save(update_fields=['last_health_ok', 'last_health_at', 'last_health_detail'])
    return ok


def load_runner():
    """Return (run_suite, None) or (None, reason) when Dev A's runner is not available yet."""
    try:
        from runner.run import run_suite
    except Exception as exc:  # ImportError, or a bug inside the runner package
        return None, f'Runner not available: {type(exc).__name__}: {exc}'
    return run_suite, None


def error_result(case, mode, message):
    """A runner-shaped dict for a test that could not be executed. Never a pass."""
    return {
        'test_id': case['id'], 'category': case.get('category'), 'principal': case.get('principal'),
        'mode': mode, 'execution_status': 'ERROR', 'verdict': 'INCONCLUSIVE',
        'assertion': case.get('assertion') or {}, 'reason': message,
        'request': {'user_id': case.get('principal'), 'message': case.get('input'), 'mode': mode},
        'response': '', 'trace': {}, 'latency_ms': None, 'error': message,
    }


def create_run(target, mode, suites, label=''):
    """Register the tests and create a QUEUED run. Returns (run, entries)."""
    entries, errors = library.discover(suites)
    return create_run_for(target, mode, entries, label or f'{", ".join(suites)} suite, {mode} mode', errors)


def create_run_for(target, mode, entries, label, errors=()):
    """Create a QUEUED run for specific entries (e.g. one imported file). Returns (run, entries)."""
    library.register(entries)
    run = TestRun.objects.create(target=target, mode=mode, total=len(entries), label=label,
                                 error='\n'.join(f'Skipped: {e}' for e in errors))
    return run, entries


def execute_run(run_id, entries, run_suite=None):
    """Run every entry against the target and ingest results. Safe to call in a thread."""
    run = TestRun.objects.get(pk=run_id)
    run.status, run.started_at = 'RUNNING', timezone.now()
    run.save(update_fields=['status', 'started_at'])
    try:
        if run_suite is None:
            run_suite, reason = load_runner()
            if run_suite is None:
                for entry in entries:
                    ingest_result(run, error_result(entry['case'], run.mode, reason), source=entry['source'])
                run.status, run.error = 'ERROR', '\n'.join(filter(None, [reason, run.error]))
                return

        for path, group in groupby(entries, key=lambda e: e['path']):
            group = list(group)
            by_id = {e['case']['id']: e for e in group}
            try:
                results = run_suite([str(path)], mode=run.mode, base_url=run.target.base_url) or []
            except Exception as exc:
                message = f'Runner crashed on {path.name}: {type(exc).__name__}: {exc}'
                results = [error_result(e['case'], run.mode, message) for e in group]
            for result in results:
                entry = by_id.pop(result.get('test_id'), None)
                if entry is None:
                    continue  # result for a test we did not plan; ignore rather than guess
                ingest_result(run, result, source=entry['source'])
            for entry in by_id.values():
                ingest_result(run, error_result(entry['case'], run.mode, 'Runner returned no result for this test'),
                              source=entry['source'])
        run.status = 'COMPLETED'
    except Exception:
        run.status = 'ERROR'
        run.error = '\n'.join(filter(None, [run.error, traceback.format_exc()[-2000:]]))
    finally:
        run.finished_at = timezone.now()
        run.save(update_fields=['status', 'error', 'finished_at'])


def start_run_in_background(run, entries):
    start_runs_in_background([(run, entries)])


def start_runs_in_background(batch):
    """Run [(run, entries), ...] one after another in one thread. The target has shared state
    (reset, inserted docs), so runs must never overlap."""
    def target():
        try:
            for run, entries in batch:
                execute_run(run.pk, entries)
        finally:
            close_old_connections()

    name = 'heisenberg-run-' + '-'.join(str(run.pk) for run, _ in batch)
    threading.Thread(target=target, name=name, daemon=True).start()
