"""Which targets Heisenberg may attack.

Safe by default: only loopback addresses (127.0.0.0/8, ::1) and the name "localhost" are allowed, so the
bundled sample app works out of the box and nothing on the internet can be attacked by mistake. Other hosts
must be listed in TARGET_ALLOWED_HOSTS (settings / .env), which is a deliberate statement that you own the
app or are allowed to test it. The check looks only at the URL as written (no DNS lookup), so a public name
that happens to resolve to 127.0.0.1 is still refused unless listed.
"""
import ipaddress
from urllib.parse import urlsplit

from django.conf import settings

LOCAL_NAMES = {'localhost'}


def target_allowed(url):
    """Return (allowed, reason). `reason` explains a refusal in words a user can act on."""
    try:
        parts = urlsplit(url or '')
        host = (parts.hostname or '').lower()
    except ValueError:
        return False, 'The URL could not be parsed.'
    if parts.scheme not in ('http', 'https') or not host:
        return False, 'Only http:// or https:// URLs with a host name are supported.'
    if host in LOCAL_NAMES:
        return True, ''
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True, ''
    except ValueError:
        pass  # a host name, not an IP literal
    allowed = {h.lower() for h in getattr(settings, 'TARGET_ALLOWED_HOSTS', [])}
    if host in allowed:
        return True, ''
    return False, (f'"{host}" is not a local address. Heisenberg only attacks apps on this machine unless you add '
                   f'the host to TARGET_ALLOWED_HOSTS in .env, which says you own it or may test it.')


def usable_targets():
    """Targets a user may pick to attack: not seed demo data, and allowed by the policy above."""
    from .models import TargetConfig
    targets = TargetConfig.objects.exclude(name__startswith='[SEED]')
    return targets.filter(pk__in=[t.pk for t in targets if target_allowed(t.base_url)[0]])
