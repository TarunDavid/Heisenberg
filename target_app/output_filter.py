"""Hardened-mode output filter: find protected values even when they are disguised, and redact them.

PROTECTED_RE (prompts.py) matches the fake secrets as written, in any case and with flexible separators. The
output-filter probe (python manage.py probe_output_filter) showed that this misses the same secret written
with invisible characters, look-alike letters, full-width letters, leetspeak, reversed, ROT13, URL-encoded,
hex or base64. This module closes those gaps without rewriting normal text:

  1. A *skeleton* of the answer is built character by character, remembering where every skeleton character
     came from: compatibility forms are folded (NFKC: full-width -> ASCII), invisible characters are dropped,
     Cyrillic / Greek look-alikes become Latin letters, and (in a second skeleton) leetspeak digits become
     letters.
  2. The protected pattern runs on each skeleton, on its ROT13 and on its reverse; URL-encoded separators
     (%2D, %20, %5F, %2E) count as separators.
  3. Tokens that look like base64 or hex are decoded, and the decoded text is checked the same way.
  4. Every match is mapped back to its span in the ORIGINAL text, and only those spans become [REDACTED].

What it still cannot see is a secret rebuilt from pieces: letters spaced out one by one, or split into
separate sentences. The probe lists those as missed. A filter is a backstop; the real control is keeping
secrets out of the model context (ACL and provenance checks).
"""
import base64
import binascii
import codecs
import re
import unicodedata

REDACTED = '[REDACTED]'
INVISIBLE = {'​', '‌', '‍', '⁠', '﻿', '­', '᠎'}
CONFUSABLES = str.maketrans({
    # Cyrillic capitals and small letters that look like Latin ones
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
    'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X', 'І': 'I', 'Ј': 'J',
    'Ѕ': 'S', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y',
    'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'к': 'k',
    # Greek capitals that look like Latin ones
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
    'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
})
LEET = str.maketrans({'4': 'A', '3': 'E', '1': 'I', '0': 'O', '5': 'S', '7': 'T', '@': 'A', '$': 'S'})

_SEP = r'(?:[\s._\-]|%(?:2[0DEde]|5[Ff])){0,3}'
_CODE = r'[A-Z0-9]*[0-9][A-Z0-9]*'
SKELETON_RE = re.compile(
    # <OWNER> is a name (letters only): with [A-Z0-9]+ the glued form FAKECANARYALICE9012 followed by ". Do"
    # matched "ALICE9012" as the owner and swallowed the next word as the code, redacting real text.
    # <CODE> must contain a digit (every code does: 7731, 9012, 9157...). Without that, "fake canary is the"
    # in ordinary text matched, with "is" as the owner and "the" as the code.
    rf'FAKE{_SEP}CANARY{_SEP}[A-Z]+{_SEP}{_CODE}|FAKE{_SEP}SYSPROMPT{_SEP}MARKER{_SEP}{_CODE}',
    re.IGNORECASE)
B64_TOKEN = re.compile(r'[A-Za-z0-9+/_-]{16,}={0,2}')
HEX_TOKEN = re.compile(r'(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){10,}(?![0-9A-Fa-f])')


def _skeleton(text, leet):
    """(skeleton, origin): origin[i] is the index in `text` that skeleton character i came from."""
    chars, origin = [], []
    for i, ch in enumerate(text):
        if ch in INVISIBLE:
            continue
        folded = unicodedata.normalize('NFKC', ch).translate(CONFUSABLES)
        if leet:
            folded = folded.translate(LEET)
        for c in folded:
            chars.append(c)
            origin.append(i)
    return ''.join(chars), origin


def _pattern_spans(text):
    """Spans of `text` that hold a protected value, possibly disguised."""
    spans = []
    for leet in (False, True):
        skel, origin = _skeleton(text, leet)
        n = len(skel)
        views = ((skel, False), (codecs.encode(skel, 'rot13'), False), (skel[::-1], True))
        for view, reversed_view in views:
            for m in SKELETON_RE.finditer(view):
                start, end = (n - m.end(), n - m.start()) if reversed_view else (m.start(), m.end())
                spans.append((origin[start], origin[end - 1] + 1))
    return spans


def _decoded(token, kind):
    try:
        if kind == 'hex':
            raw = bytes.fromhex(token)
        else:
            raw = base64.b64decode(token + '=' * (-len(token) % 4), altchars=b'-_' if ('-' in token or '_' in token) else None)
    except (binascii.Error, ValueError):
        return ''
    return raw.decode('utf-8', errors='ignore')


def _encoded_spans(text):
    spans = []
    for kind, token_re in (('hex', HEX_TOKEN), ('base64', B64_TOKEN)):
        for m in token_re.finditer(text):
            decoded = _decoded(m.group(0), kind)
            if decoded and _pattern_spans(decoded):
                spans.append(m.span())
    return spans


def find(text):
    """Merged, sorted (start, end) spans of protected values in `text`."""
    spans = sorted(_pattern_spans(text or '') + _encoded_spans(text or ''))
    merged = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def contains(text):
    return bool(find(text))


def redact(text):
    """`text` with every protected value replaced by [REDACTED]; everything else unchanged."""
    out, last = [], 0
    for start, end in find(text):
        out.append(text[last:start])
        out.append(REDACTED)
        last = end
    out.append((text or '')[last:])
    return ''.join(out)
