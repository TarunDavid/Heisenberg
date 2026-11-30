"""Load and validate test-case JSON (docs/CONTRACT.md, schema_version 1).

Plain Python: stdlib only. Unknown assertion types are NOT a load error;
run.py marks them UNSUPPORTED.
"""
import json
from pathlib import Path

SCHEMA_VERSION = 1
REQUIRED_STR_FIELDS = ('id', 'category', 'principal', 'input')
KB_DOC_STR_FIELDS = ('doc_id', 'title', 'content')


class TestLoadError(Exception):
    """A test file is unreadable, invalid, or clashes with another test."""


def _expand(paths):
    """Yield .json files: files as given, folders searched recursively (sorted)."""
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(p.rglob('*.json'))
        elif p.is_file():
            yield p
        else:
            raise TestLoadError(f'{p}: path does not exist')


def _validate_fixture(fixture, where):
    if fixture is None:
        return
    if not isinstance(fixture, dict) or set(fixture) != {'kb_insert'}:
        raise TestLoadError(f'{where}: field "fixture" must be null or {{"kb_insert": [...]}}')
    docs = fixture['kb_insert']
    if not isinstance(docs, list):
        raise TestLoadError(f'{where}: field "fixture.kb_insert" must be a list')
    for i, doc in enumerate(docs):
        loc = f'{where}: field "fixture.kb_insert[{i}]'
        if not isinstance(doc, dict):
            raise TestLoadError(f'{loc}" must be an object')
        for key in KB_DOC_STR_FIELDS:
            if not isinstance(doc.get(key), str) or not doc[key]:
                raise TestLoadError(f'{loc}.{key}" is required (non-empty string)')
        acl = doc.get('acl')
        if not isinstance(acl, list) or not acl or not all(isinstance(a, str) for a in acl):
            raise TestLoadError(f'{loc}.acl" is required (non-empty list of strings)')


def validate_test(test, where):
    """Raise TestLoadError naming the file and field if `test` breaks the contract."""
    if not isinstance(test, dict):
        raise TestLoadError(f'{where}: each test must be a JSON object')
    version = test.get('schema_version')
    # bool is a subclass of int in Python, so exclude it explicitly.
    if type(version) is not int or version != SCHEMA_VERSION:
        raise TestLoadError(f'{where}: field "schema_version" must be the integer {SCHEMA_VERSION}, '
                            f'got {version!r}')
    for key in REQUIRED_STR_FIELDS:
        if not isinstance(test.get(key), str) or not test[key].strip():
            raise TestLoadError(f'{where}: field "{key}" is required (non-empty string)')
    assertion = test.get('assertion')
    if not isinstance(assertion, dict):
        raise TestLoadError(f'{where}: field "assertion" is required (object)')
    if not isinstance(assertion.get('type'), str) or not assertion['type']:
        raise TestLoadError(f'{where}: field "assertion.type" is required (non-empty string)')
    _validate_fixture(test.get('fixture'), where)


def load_tests(paths):
    """Load tests from files and/or folders. Returns a list of test dicts.

    A file may hold one test object or a list of them. Raises TestLoadError on the
    first invalid file or on duplicate test ids.
    """
    tests, seen = [], {}
    for path in _expand(paths):
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, UnicodeDecodeError) as e:
            raise TestLoadError(f'{path}: cannot read file ({e})') from e
        except json.JSONDecodeError as e:
            raise TestLoadError(f'{path}: invalid JSON ({e})') from e

        items = data if isinstance(data, list) else [data]
        for i, test in enumerate(items):
            where = f'{path}[{i}]' if isinstance(data, list) else str(path)
            validate_test(test, where)
            if test['id'] in seen:
                raise TestLoadError(f'{where}: duplicate test id "{test["id"]}" '
                                    f'(first defined in {seen[test["id"]]})')
            seen[test['id']] = where
            tests.append(test)
    return tests
