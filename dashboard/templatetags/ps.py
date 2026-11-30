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
def mark_secrets(text):
    """Escape text, then highlight fake canaries and system-prompt markers."""
    import re

    from django.utils.html import escape
    from django.utils.safestring import mark_safe

    from dashboard.evidence import CANARY_RE, POISON_RE, SYSPROMPT_RE
    escaped = escape(text or '')
    for pattern in (CANARY_RE, SYSPROMPT_RE, POISON_RE):
        escaped = re.sub(pattern, lambda m: f'<mark>{m.group(0)}</mark>', escaped)
    return mark_safe(escaped)


@register.filter
def pretty_json(value):
    import json
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)
