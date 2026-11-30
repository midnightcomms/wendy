"""HTTPS requests to fixed enrichment providers without cross-host redirects."""

from __future__ import annotations

from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _ProviderRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        original, destination = urlsplit(request.full_url), urlsplit(newurl)
        if (original.scheme != "https" or destination.scheme != "https"
                or original.hostname != destination.hostname
                or original.port not in (None, 443) or destination.port not in (None, 443)
                or destination.username or destination.password):
            raise ValueError("Provider redirected outside its trusted HTTPS host")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def urlopen(request: Request, timeout: int | float = 10):
    """Keep provider credentials on the originally requested HTTPS host."""
    parts = urlsplit(request.full_url)
    if parts.scheme != "https" or not parts.hostname or parts.port not in (None, 443):
        raise ValueError("Provider request must use HTTPS")
    return build_opener(_ProviderRedirect()).open(request, timeout=timeout)
