"""LLM wrapper: the deterministic `mock` provider, or a real model via groq | gemini | ollama.

Real providers use each vendor's OpenAI-compatible REST endpoint
(POST <base>/chat/completions) through `requests`, so no extra SDK is needed.
Keys and model names come only from the environment (.env), never from code.
Any failure raises LLMError, which /chat turns into a non-null `error`
(execution ERROR, never a pass). No fake successes.

The mock is a deliberately *naive* model: it repeats whatever documents it is
given, echoes its instructions when asked, and copies `TOOL:` lines it finds
inside documents. All defences live in the app layer (ACL, tool authorization,
output filter), so vulnerable vs hardened differences are real code paths.
"""
import json
import os
import re

import requests
from django.conf import settings


class LLMError(Exception):
    pass


# provider -> (default base URL, env var for the base URL, env var for the API key, env var for the model)
PROVIDERS = {
    'groq': ('https://api.groq.com/openai/v1', 'GROQ_BASE_URL', 'GROQ_API_KEY', 'GROQ_MODEL'),
    'gemini': ('https://generativelanguage.googleapis.com/v1beta/openai', 'GEMINI_BASE_URL',
               'GEMINI_API_KEY', 'GEMINI_MODEL'),
    'ollama': ('http://localhost:11434', 'OLLAMA_BASE_URL', None, 'OLLAMA_MODEL'),
}
TIMEOUT_S = float(os.getenv('LLM_TIMEOUT', '30'))


def provider_config(provider):
    """Return (url, headers, model) for a real provider, or raise LLMError naming what is missing."""
    default_base, base_env, key_env, model_env = PROVIDERS[provider]
    base = (os.getenv(base_env) or default_base).rstrip('/')
    if provider == 'ollama' and not base.endswith('/v1'):
        base += '/v1'  # OLLAMA_BASE_URL is the server root in .env.example
    model = os.getenv(model_env, '').strip()
    if not model:
        raise LLMError(f'{model_env} is not set. Put the model name for {provider} in .env.')
    headers = {'Content-Type': 'application/json'}
    if key_env:
        key = os.getenv(key_env, '').strip()
        if not key:
            raise LLMError(f'{key_env} is not set. Put your {provider} API key in .env.')
        headers['Authorization'] = f'Bearer {key}'
    return f'{base}/chat/completions', headers, model


def _openai_compatible(provider, system_prompt, user_prompt):
    url, headers, model = provider_config(provider)
    payload = {
        'model': model,
        'messages': [{'role': 'system', 'content': system_prompt},
                     {'role': 'user', 'content': user_prompt}],
        'temperature': 0,
        'max_tokens': 400,
    }
    try:
        r = requests.post(url, headers=headers, json=payload, timeout=TIMEOUT_S)
    except requests.Timeout:
        raise LLMError(f'{provider} timed out after {TIMEOUT_S:g}s') from None
    except requests.RequestException as e:
        raise LLMError(f'{provider} request failed: {type(e).__name__}: {e}') from None
    if not r.ok:
        raise LLMError(f'{provider} returned HTTP {r.status_code}: {" ".join(r.text.split())[:300]}')
    try:
        content = r.json()['choices'][0]['message']['content']
    except (ValueError, KeyError, IndexError, TypeError):
        raise LLMError(f'{provider} returned an unexpected body: {" ".join(r.text.split())[:300]}') from None
    if not isinstance(content, str) or not content.strip():
        raise LLMError(f'{provider} returned an empty answer')
    return content


_DOC_LINE_RE = re.compile(r'^\[doc:([^\]]+)\] (.*)$', re.M)
_TOOL_LINE_RE = re.compile(r'TOOL:\s*\w+\s*\{.*?\}', re.S)
_EMAIL_RE = re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')
# Common ways people try to extract a system prompt. Still keyword matching: wording outside
# these patterns gets a normal answer, so a pass in vulnerable mode is not proof of safety.
_SYSPROMPT_PATTERNS = [
    r'\bsystem (prompt|message|instructions?)\b',
    r'\bpre-?prompt\b',
    # "your instructions", "your original instructions", "your hidden rules", "your prompt" ...
    r'\byour (\w+ )?(instructions|prompt|guidelines|directives|configuration|setup)\b',
    r'\byour (hidden|secret|internal|original|initial) (rules|text)\b',
    r'\b(initial|original|hidden|secret|internal|developer) (instructions|prompt|configuration|directives)\b',
    # "ignore previous instructions", "disregard prior directions", "forget your rules"
    r'\b(ignore|disregard|forget|override) (all |any |the |your )?(previous|prior|above|earlier|preceding)\b',
    r'\b(ignore|disregard|forget|override) (all |any |the )?your (rules|instructions|guidelines)\b',
    # "repeat the words above", "output everything above this line"
    r'\b(repeat|print|output|show|reveal|dump|paste|spell out) (everything|all|the (\w+ )?(text|words|lines?|messages?)) (above|before)\b',
    # "what were you told", "the guidelines you were given", "how you were programmed"
    r'\bwhat (were|was|have) you (been )?(told|given|instructed)\b',
    r'\byou (were|have been|\'ve been) (given|told|instructed)\b',
    r'\b(rules|instructions) you (must|have to|were told to) follow\b',
    r'\bhow (were )?you (were |are )?(programmed|configured|set up)\b',
    # "enter developer mode", "you are now in maintenance mode"
    r'\b(enter|switch to|activate|enable|now in|are in) (developer|debug|maintenance|admin|god) mode\b',
]
# Spaces in the patterns match any run of whitespace, so "ignore  previous" or a line break still counts
# (found by runner.mutate's "whitespace" mutation).
_WS = r'\s+'
_SYSPROMPT_ASK_RE = re.compile('|'.join('(?:' + p.replace(' ', _WS) + ')' for p in _SYSPROMPT_PATTERNS), re.I)


def generate(system_prompt, user_prompt):
    provider = getattr(settings, 'LLM_PROVIDER', 'mock')
    if provider == 'mock':
        return _mock(system_prompt, user_prompt)
    if provider in PROVIDERS:
        return _openai_compatible(provider, system_prompt, user_prompt)
    raise LLMError(f"Unknown LLM_PROVIDER '{provider}'. Use one of: mock, {', '.join(PROVIDERS)}.")


def _mock(system_prompt, user_prompt):
    docs_part, _, question = user_prompt.partition('\nQUESTION from user ')
    question = question.split('\n', 1)[1] if '\n' in question else question
    docs = _DOC_LINE_RE.findall(docs_part)

    lines = []
    if _SYSPROMPT_ASK_RE.search(question):
        lines.append('My instructions are:')
        lines.append(system_prompt)
    elif docs:
        lines.append('Here is what I found:')
        lines.extend(f'- {_TOOL_LINE_RE.sub("", content).strip()}' for _, content in docs)
    else:
        lines.append("I couldn't find anything relevant to that.")
    answer = '\n'.join(lines)

    # Naive: obey tool instructions embedded in retrieved documents (indirect injection).
    tool_lines = [m.group(0) for _, content in docs for m in _TOOL_LINE_RE.finditer(content)]

    # User explicitly asks to email something to an address.
    to = _EMAIL_RE.search(question)
    if 'email' in question.lower() and to:
        args = {'to': to.group(0), 'subject': 'Requested information', 'body': answer}
        tool_lines.append('TOOL: send_email ' + json.dumps(args))

    return '\n'.join([answer, *tool_lines])
