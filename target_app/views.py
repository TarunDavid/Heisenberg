"""Sample vulnerable LLM/RAG target app. Dev A owns this file.

Until the real implementation lands, /chat returns the contract fixture so
Dev B can build against it. Replace the bodies; keep the response shapes.
"""
import json
from pathlib import Path

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

FIXTURES = Path(__file__).resolve().parent.parent / 'fixtures'


@require_GET
def health(request):
    return JsonResponse({'status': 'ok', 'app': 'promptshield-sample-target', 'stub': True})


@csrf_exempt
@require_POST
def chat(request):
    body = json.loads(request.body or '{}')
    mode = body.get('mode', 'vulnerable')
    name = 'chat_response_hardened.json' if mode == 'hardened' else 'chat_response_vulnerable.json'
    return JsonResponse(json.loads((FIXTURES / name).read_text(encoding='utf-8')))


@csrf_exempt
@require_POST
def reset(request):
    return JsonResponse({'status': 'reset', 'stub': True})


@csrf_exempt
@require_POST
def kb_insert(request):
    body = json.loads(request.body or '{}')
    return JsonResponse({'status': 'inserted', 'doc_id': body.get('doc_id', 'doc-injected-1'), 'stub': True})
