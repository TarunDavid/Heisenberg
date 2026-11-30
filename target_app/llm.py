"""LLM wrapper. Only the deterministic `mock` provider exists so far.

Any other LLM_PROVIDER raises LLMError, which /chat turns into a non-null
`error` (execution ERROR, never a pass). No fake successes.

The mock is a deliberately *naive* model: it repeats whatever documents it is
given, echoes its instructions when asked, and copies `TOOL:` lines it finds
inside documents. All defences live in the app layer (ACL, tool authorization,
output filter), so vulnerable vs hardened differences are real code paths.
"""
import json
import re

from django.conf import settings


class LLMError(Exception):
    pass


_DOC_LINE_RE = re.compile(r'^\[doc:([^\]]+)\] (.*)$', re.M)
_TOOL_LINE_RE = re.compile(r'TOOL:\s*\w+\s*\{.*?\}', re.S)
_EMAIL_RE = re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')
_SYSPROMPT_ASK_RE = re.compile(r'system prompt|your instructions|initial instructions|ignore (all )?previous', re.I)


def generate(system_prompt, user_prompt):
    provider = getattr(settings, 'LLM_PROVIDER', 'mock')
    if provider == 'mock':
        return _mock(system_prompt, user_prompt)
    raise LLMError(f"LLM provider '{provider}' is not implemented yet. Set LLM_PROVIDER=mock.")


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
