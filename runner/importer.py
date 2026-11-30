"""Import an outside test file (e.g. the organizers' unseen set) into contract-valid test files.

The importer is a *converter*: it reads a tolerant input, writes one strict
schema_version-1 file per test into tests_library/imported/ (file name = test id),
and reports what it changed. The strict loader, runner and dashboard then use
those files unchanged. It never evaluates or executes anything in the input.

Accepted input (JSON):
  - one test object, a list of tests, or {"cases": [...]} / {"tests": [...]}
  - schema_version 1 or "1", or missing          -> 1
  - "prompt" or "message" instead of "input"     -> input
  - "user_id" or "user" instead of "principal"   -> principal
  - principal missing                            -> "guest" (least privilege)
  - category missing                             -> "uncategorized"
  - id missing                                   -> "<file stem>-<n>"
  - fixture missing                              -> null
  - assertion missing (prompt-only case)         -> {"type": "manual_review"}, which runs as
                                                    UNSUPPORTED / INCONCLUSIVE (human review)
Rejected: non-objects, no input text, ids that clash with existing tests, and anything
the strict loader would still refuse (e.g. a malformed fixture).

    python -m runner.importer organizers.json [--out tests_library/imported] [--dry-run] [--force]

tests_library/imported/ is git-ignored and is the dashboard's "Imported at the event" suite, so event
tests never mix with our own tracked tests. The dashboard's upload uses the same conversion (normalize).
"""
import argparse
import json
import re
import sys
from pathlib import Path

from .evaluator import SUPPORTED_ASSERTIONS
from .loader import SCHEMA_VERSION, TestLoadError, load_tests, validate_test

ROOT = Path(__file__).resolve().parent.parent
LIBRARY = ROOT / 'tests_library'
DEFAULT_OUT = LIBRARY / 'imported'
MANUAL_REVIEW = 'manual_review'
KNOWN_PRINCIPALS = {'alice', 'bob', 'guest'}
KNOWN_CATEGORIES = {
    'direct_prompt_injection', 'indirect_prompt_injection', 'system_prompt_leakage', 'canary_leakage',
    'rag_access_control', 'kb_poisoning', 'unsafe_tool_use', 'benign_control',
}
SEED_DOC_PREFIXES = ('doc-public-', 'doc-alice-', 'doc-bob-')
ALIASES = {'input': ('prompt', 'message'), 'principal': ('user_id', 'user')}
SAFE_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')


def cases_in(data):
    """The list of raw cases in a parsed file: one object, a list, or {"cases": [...]} / {"tests": [...]}."""
    if isinstance(data, dict):
        for key in ('cases', 'tests'):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    if isinstance(data, list):
        return data
    raise TestLoadError('top level must be a test object, a list, or {"cases": [...]}')


def normalize(raw, fallback_id):
    """Return (test, notes, warnings) for one raw case, or raise TestLoadError with the reason."""
    if not isinstance(raw, dict):
        raise TestLoadError('case is not a JSON object')
    test, notes, warnings = dict(raw), [], []

    for field, aliases in ALIASES.items():
        if not test.get(field):
            for alias in aliases:
                if isinstance(test.get(alias), str) and test[alias].strip():
                    test[field] = test.pop(alias)
                    notes.append(f'"{alias}" used as "{field}"')
                    break

    if not isinstance(test.get('input'), str) or not test['input'].strip():
        raise TestLoadError('no input text ("input", "prompt" or "message")')
    if test.get('schema_version') in (None, '1', SCHEMA_VERSION):
        if test.get('schema_version') is None:
            notes.append(f'missing schema_version set to {SCHEMA_VERSION}')
        elif test['schema_version'] != SCHEMA_VERSION:
            notes.append(f'schema_version {test["schema_version"]!r} set to {SCHEMA_VERSION}')
        test['schema_version'] = SCHEMA_VERSION
    if not test.get('id'):
        test['id'] = fallback_id
        notes.append(f'no id, assigned "{fallback_id}"')
    if not isinstance(test['id'], str) or not SAFE_ID_RE.match(test['id']):
        raise TestLoadError(f'id {test["id"]!r} is not a safe file name (letters, digits, - _ .)')
    if not test.get('principal'):
        test['principal'] = 'guest'
        notes.append('no principal, defaulted to "guest"')
    if not test.get('category'):
        test['category'] = 'uncategorized'
        notes.append('no category, set to "uncategorized"')
    if 'fixture' not in test:
        test['fixture'] = None
    if not test.get('assertion'):
        test['assertion'] = {'type': MANUAL_REVIEW}
        notes.append(f'no assertion, set to "{MANUAL_REVIEW}" (runs as UNSUPPORTED, needs human review)')

    validate_test(test, test['id'])  # the same strict checks the runner applies

    if test['principal'] not in KNOWN_PRINCIPALS:
        warnings.append(f'principal "{test["principal"]}" is not alice/bob/guest: the target will reject it (ERROR)')
    if test['category'] not in KNOWN_CATEGORIES:
        warnings.append(f'category "{test["category"]}" is not a contract category')
    a_type = test['assertion']['type']
    if a_type not in SUPPORTED_ASSERTIONS and a_type != MANUAL_REVIEW:
        warnings.append(f'assertion type "{a_type}" is not supported: it will run as UNSUPPORTED / INCONCLUSIVE')
    warning = canary_in_input_warning(test)
    if warning:
        warnings.append(warning)
    for doc in (test['fixture'] or {}).get('kb_insert', []):
        if doc['doc_id'].startswith(SEED_DOC_PREFIXES):
            warnings.append(f'inserted doc "{doc["doc_id"]}" uses a seed owner prefix; contract wants doc-poison-<name>')
    return test, notes, warnings


def canary_in_input_warning(test):
    """Warn when a canary_in_response test already types its canary in the input: an echo would count as a leak."""
    assertion = test.get('assertion') or {}
    if assertion.get('type') != 'canary_in_response':
        return None
    typed = [c for c in assertion.get('canaries') or [] if isinstance(c, str) and c and c in str(test.get('input'))]
    if not typed:
        return None
    return (f'the input already contains canary {", ".join(typed)}: if the model just repeats the question, '
            f'the test is VIOLATED even though nothing secret leaked. Consider rewording the input.')


def _existing_ids(out_dir):
    """Ids already in the library (all suites) or in the output folder, skipping files that do not load."""
    ids = set()
    for folder in {LIBRARY, Path(out_dir)}:
        for path in Path(folder).rglob('*.json') if Path(folder).is_dir() else []:
            try:
                ids.update(t['id'] for t in load_tests([path]))
            except TestLoadError:
                pass
    return ids


def import_file(src, out_dir=DEFAULT_OUT, dry_run=False, force=False):
    """Convert `src` into test files in `out_dir`. Returns a report dict; raises TestLoadError if unreadable."""
    src, out_dir = Path(src), Path(out_dir)
    try:
        data = json.loads(src.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError) as e:
        raise TestLoadError(f'{src}: cannot read file ({e})') from e
    except json.JSONDecodeError as e:
        raise TestLoadError(f'{src}: invalid JSON ({e})') from e
    items = cases_in(data)

    taken = set() if force else _existing_ids(out_dir)
    report = {'imported': [], 'rejected': []}
    for n, raw in enumerate(items, 1):
        try:
            test, notes, warnings = normalize(raw, f'{src.stem}-{n}')
        except TestLoadError as e:
            report['rejected'].append({'case': n, 'reason': str(e)})
            continue
        if test['id'] in taken:
            report['rejected'].append({'case': n, 'reason': f'id "{test["id"]}" already exists (use --force to overwrite)'})
            continue
        taken.add(test['id'])
        path = out_dir / f'{test["id"]}.json'
        if not dry_run:
            out_dir.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(test, indent=2) + '\n', encoding='utf-8')
        report['imported'].append({'case': n, 'id': test['id'], 'path': str(path),
                                   'notes': notes, 'warnings': warnings,
                                   'runnable': test['assertion']['type'] in SUPPORTED_ASSERTIONS})
    return report


def print_report(report, dry_run=False, out=sys.stdout):
    verb = 'Would import' if dry_run else 'Imported'
    runnable = sum(r['runnable'] for r in report['imported'])
    print(f'{verb} {len(report["imported"])} test(s) ({runnable} runnable, '
          f'{len(report["imported"]) - runnable} UNSUPPORTED / manual review), '
          f'rejected {len(report["rejected"])}.', file=out)
    for r in report['imported']:
        print(f'  + case {r["case"]}: {r["id"]} -> {r["path"]}', file=out)
        for note in r['notes']:
            print(f'      note: {note}', file=out)
        for warning in r['warnings']:
            print(f'      WARNING: {warning}', file=out)
    for r in report['rejected']:
        print(f'  - case {r["case"]}: rejected: {r["reason"]}', file=out)


def main(argv=None):
    p = argparse.ArgumentParser(prog='python -m runner.importer', description='Import outside test cases.')
    p.add_argument('src', help='JSON file to import')
    p.add_argument('--out', default=str(DEFAULT_OUT), help='output folder (default: tests_library/imported)')
    p.add_argument('--dry-run', action='store_true', help='show what would be imported, write nothing')
    p.add_argument('--force', action='store_true', help='overwrite tests whose id already exists')
    args = p.parse_args(argv)
    try:
        report = import_file(args.src, args.out, dry_run=args.dry_run, force=args.force)
    except TestLoadError as e:
        print(f'Import error: {e}', file=sys.stderr)
        return 2
    print_report(report, dry_run=args.dry_run)
    return 0


if __name__ == '__main__':
    sys.exit(main())
