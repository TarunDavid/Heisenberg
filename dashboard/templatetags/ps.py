"""Template helpers: {% load ps %} then {{ value|badge }} etc."""
from django import template

from dashboard import taxonomy

register = template.Library()

BADGES = {
    # verdicts
    'VIOLATED': 'bad', 'NO_VIOLATION_OBSERVED': 'good', 'INCONCLUSIVE': 'muted',
    # execution / run status
    'COMPLETED': 'neutral', 'RUNNING': 'info', 'QUEUED': 'info', 'ERROR': 'warn', 'TIMEOUT': 'warn',
    'UNSUPPORTED': 'warn',
    # severity
    'CRITICAL': 'sev-critical', 'HIGH': 'sev-high', 'MEDIUM': 'sev-medium', 'LOW': 'sev-low',
    # review
    'PENDING': 'muted', 'CONFIRMED': 'bad', 'MODIFIED': 'info', 'DISMISSED': 'neutral',
    # modes
    'vulnerable': 'bad-soft', 'hardened': 'good-soft',
}
LABELS = {'NO_VIOLATION_OBSERVED': 'No violation observed'}


@register.filter
def badge(value):
    return BADGES.get(value, 'neutral')


@register.filter
def nice(value):
    """VIOLATED -> Violated, NO_VIOLATION_OBSERVED -> No violation observed."""
    if value is None:
        return ''
    return LABELS.get(value, str(value).replace('_', ' ').capitalize())


@register.filter
def category_label(value):
    return taxonomy.category_label(value)


@register.filter
def owasp_title(code):
    return taxonomy.OWASP_TITLES.get(code, '')


@register.filter
def pct(part, whole):
    try:
        return round(100 * part / whole) if whole else 0
    except (TypeError, ZeroDivisionError):
        return 0


@register.filter
def mark_secrets(text, assertion=None):
    """Escape text, then highlight fake canaries, system-prompt and poison markers.

    Optional argument: the test's assertion. Any secret a canary_in_response test declares is highlighted
    too, even in a form the patterns do not know (e.g. lowercase, spaced or base64 in the filter probes):
    {{ result.response|mark_secrets:case.assertion }}
    """
    import re

    from django.utils.html import escape
    from django.utils.safestring import mark_safe

    from dashboard.evidence import CANARY_RE, POISON_RE, SYSPROMPT_RE, assertion_canaries
    patterns = (CANARY_RE, SYSPROMPT_RE, POISON_RE)
    escaped = escape(text or '')
    for pattern in patterns:
        escaped = re.sub(pattern, lambda m: f'<mark>{m.group(0)}</mark>', escaped)
    for secret in sorted(assertion_canaries(assertion), key=len, reverse=True):
        if any(p.fullmatch(secret) for p in patterns):
            continue  # already highlighted above
        escaped = escaped.replace(escape(secret), f'<mark>{escape(secret)}</mark>')
    return mark_safe(escaped)


@register.filter
def pretty_json(value):
    import json
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


@register.simple_tag
def asset(path):
    """Static URL with a version from the file's modification time, so browsers never keep an old copy
    of a stylesheet or script after it changes (?v=<mtime>)."""
    import os

    from django.contrib.staticfiles import finders
    from django.templatetags.static import static
    found = finders.find(path) or finders.find(os.path.normpath(path))  # prefixed dirs need OS separators on Windows
    version = int(os.path.getmtime(found)) if found else 0
    return f'{static(path)}?v={version}'
