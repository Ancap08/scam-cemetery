"""Lookalike and domain-age checks for a link's host.

Blocklists only know a phishing link after someone reports it. Most phishing
links are hours old, so a brand lookalike or a domain registered last week is
often the only signal on the first day. These adapters run the same checks the
email pipeline uses against the host of a link.

They can only add suspicion. "Not a lookalike" and "an old domain" come back
``unknown``, not ``clean``, so a link still needs a blocklist to say clean
before it can be GO. Old domains get hacked and host phishing too.
"""

import ipaddress
from dataclasses import replace
from urllib.parse import urlsplit

import httpx

from scam_cemetery.models import SourceResult
from scam_cemetery.sources.domain_age import DomainAgeSource
from scam_cemetery.sources.lookalike import BrandLookalikeSource, assess_domain


def link_host(url: str) -> str | None:
    """The lowercased host name of a link, or None for an IP address or a non-URL."""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host.lower().rstrip(".")
    return None


class LinkLookalikeSource:
    name = BrandLookalikeSource.name
    display_name = BrandLookalikeSource.display_name

    def is_configured(self) -> bool:
        return True

    async def lookup(self, url: str, client: httpx.AsyncClient) -> SourceResult:
        del client
        host = link_host(url)
        if host is None:
            return SourceResult(
                source=self.name,
                display_name=self.display_name,
                status="unknown",
                summary="Brand lookalike: no domain name to compare",
            )
        return _neutral(assess_domain(host))


class LinkDomainAgeSource(DomainAgeSource):
    async def lookup(self, url: str, client: httpx.AsyncClient) -> SourceResult:
        host = link_host(url)
        if host is None:
            return SourceResult(
                source=self.name,
                display_name=self.display_name,
                status="unknown",
                summary="Domain age: no domain name to look up",
            )
        return _neutral(await self.lookup_domain(host, client))


def _neutral(result: SourceResult) -> SourceResult:
    return replace(result, status="unknown") if result.status == "clean" else result
