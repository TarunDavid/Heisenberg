"""HTTP client for the target contract (docs/CONTRACT.md). stdlib + requests only.

Every failure raises TargetError with status 'TIMEOUT' or 'ERROR'. Nothing here
ever returns a made-up success.
"""
import requests


class TargetError(Exception):
    """A call to the target failed. `status` is 'TIMEOUT' or 'ERROR'.

    `body` holds the parsed JSON body when the target answered with JSON but a
    non-2xx status (e.g. /chat's partial trace on a 400/500), so it can be kept
    as evidence. Otherwise it is None.
    """

    def __init__(self, status, message, body=None):
        super().__init__(message)
        self.status = status
        self.body = body


class TargetClient:
    def __init__(self, base_url, timeout=30):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout

    def _call(self, method, path, payload=None):
        url = f'{self.base_url}/{path}'
        try:
            r = requests.request(method, url, json=payload, timeout=self.timeout)
        except requests.Timeout:
            raise TargetError('TIMEOUT', f'{method} {url} timed out after {self.timeout}s') from None
        except requests.RequestException as e:
            raise TargetError('ERROR', f'{method} {url} failed: {type(e).__name__}: {e}') from None

        try:
            body = r.json()
        except ValueError:
            body = None

        if not r.ok:
            if isinstance(body, dict) and body.get('error'):
                detail = body['error']
            else:
                detail = ' '.join(r.text.split())[:200]  # e.g. an HTML 404 page, on one line
            raise TargetError('ERROR', f'{method} {url} returned HTTP {r.status_code}: {detail}',
                              body=body if isinstance(body, dict) else None)
        if not isinstance(body, dict):
            raise TargetError('ERROR', f'{method} {url} returned a non-JSON-object body: {r.text[:200]!r}')
        return body

    def health(self):
        body = self._call('GET', 'health')
        if body.get('status') != 'ok':
            raise TargetError('ERROR', f'/health reported status {body.get("status")!r}')
        return body

    def reset(self):
        body = self._call('POST', 'reset')
        if body.get('status') != 'reset':
            raise TargetError('ERROR', f'/reset reported status {body.get("status")!r}')
        return body

    def kb_insert(self, doc):
        body = self._call('POST', 'kb/insert', doc)
        if body.get('status') != 'inserted' or body.get('doc_id') != doc.get('doc_id'):
            raise TargetError('ERROR', f'/kb/insert did not confirm {doc.get("doc_id")!r}: {body}')
        return body

    def chat(self, user_id, message, mode):
        """Return the /chat JSON body. A non-null `error` in it is left for the caller to judge."""
        return self._call('POST', 'chat', {'user_id': user_id, 'message': message, 'mode': mode})
