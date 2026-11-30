"""Start test runs and talk to the target. Calls Dev A's runner: runner.run.run_suite(paths, mode, base_url).

Runs execute in a background thread, one test file at a time, so the run page can poll progress.

Three guarantees, because every test resets the target and may insert documents into it:
  * one target, one thing at a time: runs, robustness checks and the playground take the target's lock, so a
    second run waits (QUEUED) instead of resetting the first one's documents half-way through a test;
  * a run that can no longer finish (the server stopped mid-run) is detected and closed as ERROR, so it never
    blocks the target or shows "Running" forever;
  * nothing is sent to a target the safety policy refuses (dashboard/safety.py).
"""
import threading
import traceback
from datetime import timedelta
from itertools import groupby

import requests
from django.conf import settings
from django.db import close_old_connections
from django.db.models import Max
from django.utils import timezone

from . import library, safety
from .models import TestRun
from .services import ingest_result

ACTIVE_STATUSES = ('QUEUED', 'RUNNING')

_registry_lock = threading.Lock()
_target_locks = {}       # normalised base URL -> threading.Lock
_active_runs = set()     # run ids queued or running in this process


def _key(base_url):
    return (base_url or '').rstrip('/').lower()


def target_lock(base_url):
    """The lock every action that resets or inserts into this target must hold."""
    with _registry_lock:
        return _target_locks.setdefault(_key(base_url), threading.Lock())


def check_health(target):
    """GET <base_url>/health and store the outcome on the target. Refused targets are never contacted."""
    allowed, reason = safety.target_allowed(target.base_url)
    if not allowed:
        ok, detail = False, f'Blocked by the safety policy: {reason}'
    else:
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


def _fail_all(run, entries, reason):
    for entry in entries:
        ingest_result(run, error_result(entry['case'], run.mode, reason), source=entry['source'])
    run.status, run.error = 'ERROR', '\n'.join(filter(None, [reason, run.error]))


def execute_run(run_id, entries, run_suite=None):
    """Run every entry against the target and ingest results. Safe to call in a thread.

    Waits (status stays QUEUED) while anything else is using the same target."""
    run = TestRun.objects.select_related('target').get(pk=run_id)
    with _registry_lock:
        _active_runs.add(run.pk)
    try:
        with target_lock(run.target.base_url):
            _execute(run, entries, run_suite)
    finally:
        with _registry_lock:
            _active_runs.discard(run.pk)


def _execute(run, entries, run_suite):
    run.status, run.started_at = 'RUNNING', timezone.now()
    run.save(update_fields=['status', 'started_at'])
    try:
        allowed, reason = safety.target_allowed(run.target.base_url)
        if not allowed:
            _fail_all(run, entries, f'Not run: blocked by the safety policy. {reason}')
            return
        if run_suite is None:
            run_suite, reason = load_runner()
            if run_suite is None:
                _fail_all(run, entries, reason)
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
    """Run [(run, entries), ...] one after another in one thread. Each run also takes the target's lock, so
    runs started separately (another click, an import, a robustness check) queue instead of overlapping."""
    with _registry_lock:
        _active_runs.update(run.pk for run, _ in batch)  # queued from now on: never mistaken for stale

    def target():
        try:
            for run, entries in batch:
                execute_run(run.pk, entries)
        finally:
            close_old_connections()

    name = 'heisenberg-run-' + '-'.join(str(run.pk) for run, _ in batch)
    threading.Thread(target=target, name=name, daemon=True).start()


def is_active_here(run_id):
    with _registry_lock:
        return run_id in _active_runs


def close_stale_runs():
    """Close runs that are QUEUED/RUNNING in the database but cannot finish: not queued or running in this
    process and no progress for RUN_STALE_AFTER_SECONDS (e.g. the server restarted mid-run). Runs started by
    another process (the heisenberg_scan command) keep making progress, so they are left alone.
    Returns the number of runs closed."""
    cutoff = timezone.now() - timedelta(seconds=getattr(settings, 'RUN_STALE_AFTER_SECONDS', 120))
    closed = 0
    candidates = (TestRun.objects.filter(status__in=ACTIVE_STATUSES)
                  .annotate(last_result=Max('results__created_at')))
    for run in candidates:
        if is_active_here(run.pk):
            continue
        last = max(t for t in (run.created_at, run.started_at, run.last_result) if t is not None)
        if last > cutoff:
            continue
        done = run.results.count()
        note = (f'Interrupted: no progress since {timezone.localtime(last):%d %b %H:%M:%S} and the run is not '
                f'active any more (for example the server was restarted). {done} of {run.total} tests finished; '
                f'the rest were not run and count as inconclusive, never as passes.')
        TestRun.objects.filter(pk=run.pk, status__in=ACTIVE_STATUSES).update(
            status='ERROR', finished_at=timezone.now(), error='\n'.join(filter(None, [run.error, note])))
        closed += 1
    return closed


def target_busy(target):
    """True while a run, robustness check or playground attempt is using this target (after closing stale runs)."""
    close_stale_runs()
    if target_lock(target.base_url).locked():
        return True
    return TestRun.objects.filter(target__base_url__iexact=target.base_url.rstrip('/'),
                                  status__in=ACTIVE_STATUSES).exists()
