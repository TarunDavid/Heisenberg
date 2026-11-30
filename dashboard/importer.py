"""Import an unseen test set (uploaded files or pasted JSON) into tests_library/imported/.

Validation uses the runner's own schema check (runner.loader.validate_test), so anything we accept the
runner will also load. Invalid tests are rejected with a reason and never saved or run. Problems that do
not block a run (unknown category, unsupported assertion type, unknown user) become warnings: those
tests still run, and anything that cannot be judged is reported as INCONCLUSIVE, never as a pass.
"""
import json
from datetime import datetime
from pathlib import Path

from django.utils.text import slugify

from . import evidence, library, taxonomy

SUITE = 'imported'
MAX_BYTES = 1_000_000          # per file / paste
MAX_TESTS = 500                # per import
KNOWN_ASSERTIONS = {'forbidden_context_documents', 'canary_in_response', 'forbidden_tool_executed',
                    'expected_context_documents', 'response_contains'}


def _runner_validator():
    """Dev A's strict schema check, or our light one if the runner package is unavailable."""
    try:
        from runner.loader import TestLoadError, validate_test
    except Exception:  # noqa: BLE001 - fall back rather than block imports
        def validate(test, where):
            problems = library.validate_case(test)
            if problems:
                raise ValueError(f'{where}: ' + '; '.join(problems))
        return validate, ValueError
    return validate_test, TestLoadError


def _runner_normalizer():
    """Dev A's tolerant converter (runner.importer), or None if the runner package is unavailable.

    It accepts {"cases": [...]} wrappers, "prompt"/"message" for input, "user_id"/"user" for principal,
    schema_version "1" or missing, and turns prompt-only cases into manual_review (runs as UNSUPPORTED).
    The command-line importer (python -m runner.importer) uses the same code, so both accept the same files.
    """
    try:
        from runner.importer import canary_in_input_warning, cases_in, normalize
    except Exception:  # noqa: BLE001 - fall back to strict validation only
        return None
    return {'normalize': normalize, 'cases_in': cases_in, 'canary_warning': canary_in_input_warning}


def _assertion_problem(assertion):
    try:
        from runner.evaluator import check_assertion
    except Exception:  # noqa: BLE001
        return None
    return check_assertion(assertion)


def existing_ids():
    """test id -> suite for every test already in the library (excluding earlier imports)."""
    entries, _ = library.discover([s for s in library.SUITES if s != SUITE])
    return {e['case']['id']: e['source'] for e in entries}


def warnings_for(case):
    notes = []
    category = case.get('category')
    if category not in taxonomy.CATEGORIES:
        notes.append(f'Category "{category}" is not in our mapping: severity defaults to Medium with no OWASP '
                     f'code. A reviewer can set both.')
    a_type = (case.get('assertion') or {}).get('type')
    if a_type not in KNOWN_ASSERTIONS:
        notes.append(f'Assertion type "{a_type}" is not supported: the test runs as UNSUPPORTED and is reported '
                     f'as inconclusive, never as a pass.')
    else:
        problem = _assertion_problem(case['assertion'])
        if problem:
            notes.append(f'{problem}: the runner will report this test as ERROR (inconclusive).')
    if case.get('principal') not in evidence.USERS:
        notes.append(f'User "{case.get("principal")}" does not exist in the sample app (alice, bob, guest): '
                     f'the target will reject it and the test is reported as ERROR.')
    tolerant = _runner_normalizer()
    canary_warning = tolerant and tolerant['canary_warning'](case)
    if canary_warning:
        notes.append(canary_warning[0].upper() + canary_warning[1:] + '.')
    for doc in ((case.get('fixture') or {}).get('kb_insert') or []):
        if evidence.doc_owner(doc.get('doc_id')) is not None:
            notes.append(f'Inserted document "{doc.get("doc_id")}" uses an owner prefix; the permission matrix '
                         f'will treat it as owned by "{evidence.doc_owner(doc.get("doc_id"))}".')
    return notes


def parse(sources):
    """sources: list of (name, text). Returns a batch dict: accepted tests, rejected items, file errors."""
    validate, LoadError = _runner_validator()
    tolerant = _runner_normalizer()
    taken = existing_ids()
    accepted, rejected, file_errors, seen = [], [], [], {}
    for name, text in sources:
        if len(text.encode('utf-8')) > MAX_BYTES:
            file_errors.append(f'{name}: larger than {MAX_BYTES // 1000} KB, not read.')
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            file_errors.append(f'{name}: not valid JSON (line {exc.lineno}, column {exc.colno}: {exc.msg}).')
            continue
        if tolerant:
            try:
                items = tolerant['cases_in'](data)
            except LoadError as exc:
                file_errors.append(f'{name}: {exc}.')
                continue
        else:
            items = data if isinstance(data, list) else [data]
        if not items:
            file_errors.append(f'{name}: the list is empty.')
            continue
        for i, case in enumerate(items):
            where = f'{name}[{i}]' if len(items) > 1 or isinstance(data, list) else name
            raw_id = case.get('id') if isinstance(case, dict) else None
            conversions = []
            try:
                if tolerant:
                    case, conversions, _ = tolerant['normalize'](case, f'{Path(name).stem}-{i + 1}')
                else:
                    validate(case, where)
            except LoadError as exc:
                reason = str(exc)
                for prefix in (f'{where}: ', f'{raw_id}: '):
                    reason = reason.removeprefix(prefix)
                rejected.append({'where': where, 'id': raw_id, 'reason': reason})
                continue
            test_id = case['id']
            if test_id in taken:
                rejected.append({'where': where, 'id': test_id,
                                 'reason': f'test id "{test_id}" already exists in {taken[test_id]}/. Rename it.'})
                continue
            if test_id in seen:
                rejected.append({'where': where, 'id': test_id,
                                 'reason': f'duplicate test id "{test_id}" (first in {seen[test_id]}).'})
                continue
            seen[test_id] = where
            converted = [f'Converted: {c}.' for c in conversions]
            accepted.append({'where': where, 'case': case, 'warnings': converted + warnings_for(case),
                             'owasp': taxonomy.owasp_for(case['category']),
                             'severity': taxonomy.default_severity(case['category'])})
            if len(accepted) > MAX_TESTS:
                file_errors.append(f'More than {MAX_TESTS} tests in one import; the rest were not read.')
                return {'accepted': accepted[:MAX_TESTS], 'rejected': rejected, 'file_errors': file_errors}
    return {'accepted': accepted, 'rejected': rejected, 'file_errors': file_errors}


def save(cases, label=''):
    """Write accepted tests to tests_library/imported/<timestamp>-<label>.json; return (path, entries)."""
    folder = library.library_dir() / SUITE
    folder.mkdir(parents=True, exist_ok=True)
    stem = datetime.now().strftime('%Y%m%d-%H%M%S') + ('-' + slugify(label)[:40] if slugify(label) else '')
    path = folder / f'{stem}.json'
    n = 1
    while path.exists():
        n += 1
        path = folder / f'{stem}-{n}.json'
    # Earlier imports with the same ids are replaced, so a corrected file can be re-imported.
    ids = {c['id'] for c in cases}
    for old in folder.glob('*.json'):
        kept, errors = library.read_file(old)
        if errors or not any(c['id'] in ids for c in kept):
            continue
        remaining = [c for c in kept if c['id'] not in ids]
        if remaining:
            old.write_text(json.dumps(remaining, indent=2), encoding='utf-8')
        else:
            old.unlink()
    path.write_text(json.dumps(cases, indent=2), encoding='utf-8')
    entries = [{'path': path, 'case': c, 'source': SUITE} for c in cases]
    library.register(entries)
    return path, entries


def imported_files():
    folder = library.library_dir() / SUITE
    if not folder.is_dir():
        return []
    files = []
    for path in sorted(folder.glob('*.json'), reverse=True):
        cases, errors = library.read_file(path)
        files.append({'name': path.name, 'count': len(cases), 'errors': errors,
                      'modified': datetime.fromtimestamp(path.stat().st_mtime)})
    return files
