# runner/ (Dev A)

Plain Python package. Planned modules:
- `loader.py`: load and validate test-case JSON (schema_version 1)
- `client.py`: HTTP client for the target contract (/chat, /reset, /kb/insert)
- `evaluator.py`: assertion types -> verdict (unknown type -> UNSUPPORTED)
- `run.py`: execute a suite and return results as dicts (see fixtures/test_result.json)
