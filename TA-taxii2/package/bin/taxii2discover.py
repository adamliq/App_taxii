#!/usr/bin/env python
"""``| taxii2discover`` - list the API roots of a TAXII 2 server.

Usage::

    | taxii2discover feed=<name> [taxii_version=auto|2.0|2.1]
    | taxii2discover url=<discovery URL> [account=<credential>] [taxii_version=...]

Returns one row per API root listed by the discovery document: ``url``,
``title``, ``description``, ``versions`` (multivalue), ``max_content_length``,
``is_default``, plus ``status`` / ``error`` / ``hint`` when an API root
could not be read.  When the URL is itself an API root a single row
describing it is returned (``is_default`` = ``true``: it is the root that
would be used).
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import sys
import time
import urllib.parse as urllib_parse

from splunklib.searchcommands import (Configuration, GeneratingCommand, Option, dispatch,
                                      validators)

from taxii2_common.client import TaxiiError, ensure_trailing_slash, redact_url
from taxii2_common.diagnostics import CommandSupport

OUTPUT_FIELDS = ("_time", "url", "title", "description", "versions", "max_content_length",
                 "is_default", "status", "error", "hint", "discovery_title", "taxii_version")


def _is_discovery(data):
    """Same rule as TaxiiClient.resolve_api_root: API roots carry versions."""
    return "api_roots" in data or ("versions" not in data and "max_content_length" not in data)


def root_row(now, url, info, is_default, discovery_title, version, error=None):
    """Build one ordered output row."""
    info = info or {}
    versions = [str(v) for v in (info.get("versions") or [])]
    max_len = info.get("max_content_length")
    row = {
        "_time": now,
        "url": redact_url(url) or "",
        "title": info.get("title") or "",
        "description": info.get("description") or "",
        "versions": versions if versions else "",
        "max_content_length": max_len if isinstance(max_len, int) else (max_len or ""),
        "is_default": "true" if is_default else "false",
        "status": "error" if error is not None else "ok",
        "error": error.message if isinstance(error, TaxiiError) else "",
        "hint": (getattr(error, "hint", None) or "") if error is not None else "",
        "discovery_title": discovery_title or "",
        "taxii_version": version or "",
    }
    return dict((field, row[field]) for field in OUTPUT_FIELDS)


@Configuration(distributed=False)
class Taxii2DiscoverCommand(CommandSupport, GeneratingCommand):
    """List the API roots advertised by a TAXII discovery endpoint.

    ##Syntax

    | taxii2discover (feed=<name> | url=<url> [account=<name>]) [taxii_version=auto|2.0|2.1]
    """

    command_name = "taxii2discover"

    feed = Option(doc="**Syntax:** **feed=***<name>* **Description:** use this feed's server.")
    url = Option(doc="**Syntax:** **url=***<url>* **Description:** discovery URL.")
    account = Option(doc="**Syntax:** **account=***<name>* **Description:** credential to use.")
    taxii_version = Option(
        doc="**Syntax:** **taxii_version=***auto|2.0|2.1*",
        validate=validators.Set("auto", "2.0", "2.1"))

    def _rows(self):
        feed_name, feed = self.load_target()
        client = self.make_client(feed)
        url = ensure_trailing_slash(feed.get("url") or "")
        data = client.discover(url)
        now = time.time()

        if not _is_discovery(data):
            # The URL is an API root itself.
            self.taxii_logger.info("command=taxii2discover feed=%s url=%s api_roots=1 "
                                   "kind=api_root", feed_name or "", redact_url(url))
            yield root_row(now, url, data, True, "", client.version)
            return

        discovery_title = data.get("title") or ""
        roots = []
        for raw in data.get("api_roots") or []:
            if raw:
                root = ensure_trailing_slash(urllib_parse.urljoin(url, str(raw)))
                if root not in roots:
                    roots.append(root)
        default = data.get("default")
        default = ensure_trailing_slash(urllib_parse.urljoin(url, str(default))) if default else None
        if default and default not in roots:
            roots.insert(0, default)
        self.taxii_logger.info("command=taxii2discover feed=%s url=%s api_roots=%d",
                               feed_name or "", redact_url(url), len(roots))
        if not roots:
            self.write_warning("The discovery document lists no API roots.")
        for root in roots:
            try:
                info = client.get_api_root(root)
                error = None
            except TaxiiError as exc:
                info, error = None, exc
                self.taxii_logger.warning(
                    'command=taxii2discover api_root=%s status=error http_status=%s error="%s"',
                    redact_url(root), exc.status or "", exc.message)
            yield root_row(now, root, info, root == default, discovery_title, client.version,
                           error)

    def generate(self):
        return self.guarded(self._rows())


if __name__ == "__main__":
    dispatch(Taxii2DiscoverCommand, sys.argv, sys.stdin, sys.stdout, __name__)
