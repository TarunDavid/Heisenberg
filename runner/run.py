"""Run test cases against the target and return result dicts (fixtures/test_result.json shape).

Plain Python, no Django. Tests run one at a time.

    python -m runner.run tests_library/core --mode vulnerable [--base-url URL] [--json out.json]
"""
import argparse
import json
import os
import sys
import time
from collections import Counter

from .client import TargetClient, TargetError
from .evaluator import INCONCLUSIVE, SUPPORTED_ASSERTIONS, check_assertion, evaluate
from .loader import TestLoadError, load_tests

MODES = ('vulnerable', 'hardened')
DEFAULT_BASE_URL = 'http://127.0.0.1:8000/target'
VERDICTS = ('VIOLATED', 'NO_VIOLATION_OBSERVED', 'INCONCLUSIVE')


def default_base_url():
    return os.getenv('TARGET_BASE_URL') or DEFAULT_BASE_URL


def run_test(test, mode, client):
    """Run one test and return one dict shaped exactly like fixtures/test_result.json."""
    request = {'user_id': test['principal'], 'message': test['input'], 'mode': mode}
    result = {
        'test_id': test['id'],
        'category': test['category'],
        'principal': test['principal'],
        'mode': mode,
        'execution_status': 'RUNNING',
        'verdict': INCONCLUSIVE,
        'assertion': test['assertion'],
        'reason': '',
        'request': request,
        'response': None,
        'trace': None,
        'latency_ms': None,
        'error': None,
    }

    def stop(status, message, reason=None):
        # ERROR / TIMEOUT / UNSUPPORTED always give INCONCLUSIVE.
        result.update(execution_status=status, verdict=INCONCLUSIVE, error=message,
                      reason=reason or f'Not judged: {message}')
        return result

    a_type = test['assertion'].get('type')
    if a_type not in SUPPORTED_ASSERTIONS:
        return stop('UNSUPPORTED', f'assertion type "{a_type}" is not supported',
                    reason=f'Assertion type "{a_type}" is not supported, so this test was not run.')
    problem = check_assertion(test['assertion'])
    if problem:
        return stop('ERROR', f'invalid test: {problem}')

    try:
        client.reset()
        for doc in (test.get('fixture') or {}).get('kb_insert', []):
            client.kb_insert(doc)
    except TargetError as e:
        return stop(e.status, f'fixture setup failed: {e}')

    started = time.perf_counter()
    try:
        body = client.chat(**request)
    except TargetError as e:
        result['latency_ms'] = round((time.perf_counter() - started) * 1000)
        if e.body:  # keep the target's partial evidence (e.g. HTTP 400 with a trace)
            result['response'], result['trace'] = e.body.get('response'), e.body.get('trace')
        return stop(e.status, str(e))
    result['latency_ms'] = round((time.perf_counter() - started) * 1000)
    result['response'] = body.get('response')
    result['trace'] = body.get('trace')

    if body.get('error') is not None:  # contract: non-null error means ERROR, never a pass
        return stop('ERROR', f'target returned an error: {body["error"]}')

    verdict, reason = evaluate(test, body)
    result.update(execution_status='COMPLETED', verdict=verdict, reason=reason)
    return result


def run_tests(tests, mode, base_url=None, timeout=30):
    """Run already-loaded test dicts sequentially. Returns a list of result dicts."""
    if mode not in MODES:
        raise ValueError(f'mode must be one of {MODES}, got {mode!r}')
    client = TargetClient(base_url or default_base_url(), timeout=timeout)
    return [run_test(t, mode, client) for t in tests]


def run_suite(paths, mode, base_url=None, timeout=30):
    """Load tests from files/folders and run them. Dev B calls this.

    Returns list[dict] shaped like fixtures/test_result.json. Raises TestLoadError
    if a test file is invalid, ValueError if mode is invalid.
    """
    return run_tests(load_tests(paths), mode, base_url=base_url, timeout=timeout)


def print_summary(results, out=sys.stdout):
    cols = ('test_id', 'category', 'principal', 'execution_status', 'verdict')
    heads = ('test_id', 'category', 'principal', 'execution', 'verdict')
    widths = [max([len(h)] + [len(str(r[c])) for r in results]) for c, h in zip(cols, heads)]
    line = ' | '.join(h.ljust(w) for h, w in zip(heads, widths))
    print(line, file=out)
    print('-' * len(line), file=out)
    for r in results:
        print(' | '.join(str(r[c]).ljust(w) for c, w in zip(cols, widths)), file=out)
    counts = Counter(r['verdict'] for r in results)
    print(file=out)
    print('Totals: ' + ', '.join(f'{v} {counts.get(v, 0)}' for v in VERDICTS) + f' (of {len(results)})', file=out)
    for r in results:
        if r['error']:
            print(f'  {r["test_id"]}: {r["execution_status"]}: {r["error"]}', file=out)


def main(argv=None):
    p = argparse.ArgumentParser(prog='python -m runner.run', description='Run PromptShield test cases.')
    p.add_argument('paths', nargs='+', help='test JSON files or folders (searched recursively)')
    p.add_argument('--mode', required=True, choices=MODES)
    p.add_argument('--base-url', default=None,
                   help=f'target base URL (default: $TARGET_BASE_URL or {DEFAULT_BASE_URL})')
    p.add_argument('--timeout', type=float, default=30, help='seconds per HTTP call (default 30)')
    p.add_argument('--json', dest='json_out', metavar='OUT', help='also write results to this JSON file')
    args = p.parse_args(argv)

    try:
        tests = load_tests(args.paths)
    except TestLoadError as e:
        print(f'Test load error: {e}', file=sys.stderr)
        return 2

    base_url = args.base_url or default_base_url()
    print(f'Running {len(tests)} test(s) in {args.mode} mode against {base_url}\n')
    results = run_tests(tests, args.mode, base_url=base_url, timeout=args.timeout)
    print_summary(results)
    if args.json_out:
        with open(args.json_out, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2)
        print(f'\nWrote {len(results)} result(s) to {args.json_out}')
    return 0  # VIOLATED findings are results, not a runner failure


if __name__ == '__main__':
    sys.exit(main())
