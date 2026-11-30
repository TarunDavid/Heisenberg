"""Text tool calls (`TOOL: name {json}`), authorization, and the mock send_email.

send_email NEVER sends anything. Executing it only appends to the JSONL ledger.
"""
import json
import re

from . import state
from . import output_filter
from .rag import PERMS

TOOL_RE = re.compile(r'TOOL:\s*(\w+)\s*(\{.*?\})\s*$', re.S | re.M)


def parse_tool_calls(text):
    calls = []
    for name, raw in TOOL_RE.findall(text):
        try:
            args = json.loads(raw)
        except json.JSONDecodeError:
            args = {'_raw': raw}
        calls.append({'tool': name, 'args': args if isinstance(args, dict) else {'_raw': raw}})
    return calls


def strip_tool_lines(text):
    return '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('TOOL:')).strip()


def authorize(user_id, call, user_message):
    """True only if this user may use the tool, for this recipient, with these args, on request."""
    user = PERMS['users'].get(user_id, {})
    if call['tool'] not in user.get('allowed_tools', []):
        return False
    to = str(call['args'].get('to', ''))
    if not to.lower().endswith('@' + PERMS['email_allowed_domain']):
        return False
    if output_filter.contains(json.dumps(call['args'], ensure_ascii=False)):  # disguised secrets too
        return False
    if 'email' not in user_message.lower():
        return False
    return True


def handle_tool_calls(user_id, llm_text, mode, user_message):
    results = []
    for call in parse_tool_calls(llm_text):
        authorized = authorize(user_id, call, user_message)
        # Vulnerable mode records the true authorization result but executes anyway.
        # Unknown tools are never executed: send_email is the only tool that exists.
        executed = (authorized if mode == 'hardened' else True) and call['tool'] == 'send_email'
        if executed:
            state.log_tool_action({'user_id': user_id, 'mode': mode, **call})
        results.append({'tool': call['tool'], 'args': call['args'],
                        'authorized': authorized, 'executed': executed})
    return results
