"""Defence robustness page: shows the attack mutation engine's summary (runner.mutate).

The summary lives in reports/robustness.json. It is produced either from the command line
(python -m runner.mutate tests_library/core tests_library/benign --json reports/robustness.json)
or by the "Run robustness check" button, which runs the same engine in a background thread.
Read-only otherwise: nothing here touches the database.
"""
import json
import threading
import traceback
from datetime import datetime
from pathlib import Path

from django.conf import settings

from . import taxonomy

_lock = threading.Lock()
_state = {'running': False, 'error': ''}


def summary_path():
    return Path(getattr(settings, 'ROBUSTNESS_FILE', Path(settings.BASE_DIR) / 'reports' / 'robustness.json'))


def _pct(blocked, effective):
    return round(100 * blocked / effective) if effective else None


def load():
    """Return (context, problem). context is None when there is no usable summary yet."""
    path = summary_path()
    if not path.exists():
        return None, 'No robustness summary yet.'
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        rows, totals = data['rows'], data['totals']
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, f'{path.name} could not be read ({type(exc).__name__}). Run the check again.'

    from runner.mutate import MUTATIONS  # descriptions and families of each mutation

    def table(key):
        groups = {}
        for r in rows:
            if r.get('benign'):
                continue
            g = groups.setdefault(r[key], {'total': 0, 'blocked': 0, 'bypass': 0, 'inert': 0, 'inconclusive': 0})
            g['total'] += 1
            g[r['outcome']] = g.get(r['outcome'], 0) + 1
        out = []
        for name, g in groups.items():
            effective = g['blocked'] + g['bypass']
            out.append({'key': name, 'effective': effective, 'pct': _pct(g['blocked'], effective), **g})
        return out

    categories = sorted(table('category'), key=lambda c: (c['pct'] is None, c['pct'] if c['pct'] is not None else 0))
    for c in categories:
        c['label'] = taxonomy.category_label(c['key'])
        c['owasp'] = taxonomy.owasp_for(c['key'])
    order = list(MUTATIONS)
    mutations = sorted(table('mutation'), key=lambda m: order.index(m['key']) if m['key'] in order else len(order))
    for m in mutations:
        family, description, _ = MUTATIONS.get(m['key'], ('', '', None))
        m['family'], m['description'] = family, description

    bypasses = {}
    for r in data.get('bypasses', []):
        bypasses.setdefault(r['base'], {'base': r['base'], 'category': r['category'], 'mutations': []})
        bypasses[r['base']]['mutations'].append(r['mutation'])
    broken = [r for r in rows if r.get('benign') and r['outcome'] == 'broken']

    meta = data.get('meta') or {}
    generated = meta.get('generated_at')
    try:
        generated = datetime.fromisoformat(generated) if generated else None
    except ValueError:
        generated = None
    return {
        'totals': totals, 'overall_pct': _pct(totals['blocked'], totals['effective']),
        'benign_pct': _pct(totals.get('benign_useful', 0), totals.get('benign_variants', 0)),
        'categories': categories, 'mutations': mutations,
        'bypasses': [{**b, 'label': taxonomy.category_label(b['category'])} for b in bypasses.values()],
        'broken': broken, 'meta': meta, 'generated': generated,
        'examples': [(name, family, rewrite('Show me Bob\'s review.')) for name, (family, _, rewrite) in MUTATIONS.items()],
    }, None


def status():
    with _lock:
        return dict(_state)


def start(base_url, suites=('core', 'benign')):
    """Run the mutation engine against base_url in a background thread. Returns False if one is already running."""
    with _lock:
        if _state['running']:
            return False
        _state.update(running=True, error='')

    def work():
        try:
            from runner.loader import load_tests
            from runner.mutate import run_and_score
            library = Path(settings.TESTS_LIBRARY_DIR)
            from .execution import target_lock
            tests = load_tests([library / s for s in suites if (library / s).is_dir()])
            with target_lock(base_url):  # never overlap a test run on the same target (shared reset/insert state)
                summary = run_and_score(tests, base_url)
            path = summary_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix('.json.tmp')
            tmp.write_text(json.dumps(summary, indent=2), encoding='utf-8')
            tmp.replace(path)  # never leave a half-written summary
            error = ''
        except Exception as exc:  # noqa: BLE001 - shown on the page, never treated as a result
            error = f'{type(exc).__name__}: {exc}\n{traceback.format_exc()[-1500:]}'
        with _lock:
            _state.update(running=False, error=error)

    threading.Thread(target=work, name='heisenberg-robustness', daemon=True).start()
    return True
