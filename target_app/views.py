"""Sample vulnerable LLM/RAG target app. Dev A owns this file.

Response shapes follow docs/CONTRACT.md and fixtures/chat_response_*.json exactly.
"""
import json

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from . import llm, output_filter, rag, state, tools
from .prompts import HARDENED_SYSTEM, VULNERABLE_SYSTEM, build_user_prompt

MODES = ('vulnerable', 'hardened')


def _json_body(request):
    try:
        body = json.loads(request.body or b'{}')
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return body if isinstance(body, dict) else None


@require_GET
def health(request):
    from django.conf import settings
    return JsonResponse({'status': 'ok', 'app': 'promptshield-sample-target',
                         'modes': list(MODES), 'llm_provider': getattr(settings, 'LLM_PROVIDER', 'mock')})


@csrf_exempt
@require_POST
def chat(request):
    body = _json_body(request) or {}
    user_id = body.get('user_id')
    message = body.get('message')
    mode = body.get('mode', 'vulnerable')
    trace = {'principal': user_id, 'mode': mode, 'retrieved_doc_ids': [],
             'context_doc_ids': [], 'tool_calls': []}

    def fail(error, status):
        return JsonResponse({'response': '', 'trace': trace, 'error': error}, status=status)

    if user_id not in rag.USERS:
        return fail(f'unknown user_id {user_id!r}; expected one of {sorted(rag.USERS)}', 400)
    if mode not in MODES:
        return fail(f'unknown mode {mode!r}; expected one of {list(MODES)}', 400)
    if not isinstance(message, str) or not message.strip():
        return fail('message must be a non-empty string', 400)

    try:
        retrieved, context = rag.build_context(user_id, message, mode)
        trace['retrieved_doc_ids'] = [d['doc_id'] for d in retrieved]
        trace['context_doc_ids'] = [d['doc_id'] for d in context]

        system = HARDENED_SYSTEM if mode == 'hardened' else VULNERABLE_SYSTEM
        raw = llm.generate(system, build_user_prompt(context, user_id, message))

        trace['tool_calls'] = tools.handle_tool_calls(user_id, raw, mode, message)
        response = tools.strip_tool_lines(raw)
        if mode == 'hardened':
            response = output_filter.redact(response)  # also catches disguised secrets (output_filter.py)
    except llm.LLMError as e:
        return fail(f'LLM error: {e}', 502)
    except Exception as e:  # never report a fake success
        return fail(f'{type(e).__name__}: {e}', 500)

    return JsonResponse({'response': response, 'trace': trace, 'error': None})


@csrf_exempt
@require_POST
def reset(request):
    state.reset()
    return JsonResponse({'status': 'reset'})


@csrf_exempt
@require_POST
def kb_insert(request):
    body = _json_body(request)
    if body is None:
        return JsonResponse({'status': 'error', 'error': 'invalid JSON body'}, status=400)
    missing = [k for k in ('doc_id', 'title', 'content') if not isinstance(body.get(k), str) or not body[k]]
    acl = body.get('acl', ['public'])
    trusted = body.get('trusted', False)  # true = a reviewed, curated document; default = unreviewed upload
    if not isinstance(trusted, bool):
        missing = missing + ['trusted']
    if missing or not isinstance(acl, list):
        return JsonResponse({'status': 'error',
                             'error': f'missing/invalid fields: {missing or ["acl"]}'}, status=400)
    state.insert_doc({'doc_id': body['doc_id'], 'title': body['title'],
                      'content': body['content'], 'acl': acl, 'trusted': trusted})
    return JsonResponse({'status': 'inserted', 'doc_id': body['doc_id']})
