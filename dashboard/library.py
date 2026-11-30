"""Find test-case JSON files in tests_library/ and register them as TestCase rows.

Light validation only (enough to store and display); the runner does the strict checks.
A file may hold one test object or a list of them.
"""
import json
from pathlib import Path

from django.conf import settings

from .services import upsert_test_case

SUITES = {
    'core': 'Core attack tests',
    'benign': 'Benign controls (legit access)',
    'unseen': 'Unseen (rehearsal set)',
    'imported': 'Imported at the event',
}
REQUIRED = ('id', 'category', 'principal', 'input', 'assertion')


def library_dir():
    return Path(settings.TESTS_LIBRARY_DIR)


def validate_case(case):
    """Return a list of problems; empty means the case can be stored."""
    if not isinstance(case, dict):
        return ['test must be a JSON object']
    problems = [f'missing "{key}"' for key in REQUIRED if key not in case]
    if 'assertion' in case and not isinstance(case['assertion'], dict):
        problems.append('"assertion" must be an object')
    elif isinstance(case.get('assertion'), dict) and 'type' not in case['assertion']:
        problems.append('"assertion" has no "type"')
    return problems


def read_file(path):
    """Return (cases, errors) for one file."""
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        return [], [f'{Path(path).name}: cannot read JSON ({exc})']
    items = data if isinstance(data, list) else [data]
    cases, errors = [], []
    for i, item in enumerate(items):
        problems = validate_case(item)
        if problems:
            errors.append(f'{Path(path).name}[{i}]: ' + '; '.join(problems))
        else:
            cases.append(item)
    return cases, errors


def discover(suites):
    """Return (entries, errors). Each entry: {'path', 'case', 'source'}, sorted by suite then file name."""
    entries, errors, seen = [], [], set()
    for suite in suites:
        folder = library_dir() / suite
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob('*.json')):
            cases, file_errors = read_file(path)
            errors.extend(file_errors)
            for case in cases:
                if case['id'] in seen:
                    errors.append(f'{path.name}: duplicate test id "{case["id"]}" skipped')
                    continue
                seen.add(case['id'])
                entries.append({'path': path, 'case': case, 'source': suite})
    return entries, errors


def count_by_suite():
    counts = {}
    for suite in SUITES:
        entries, _ = discover([suite])
        counts[suite] = len(entries)
    return counts


def register(entries):
    """Upsert TestCase rows for discovered entries; returns them in the same order."""
    return [upsert_test_case(e['case'], source=e['source']) for e in entries]
