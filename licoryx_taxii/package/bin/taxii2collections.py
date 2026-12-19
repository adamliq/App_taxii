#!/usr/bin/env python
"""``| taxii2collections`` - list the collections of a TAXII 2 API root.

Usage::

    | taxii2collections feed=<name> [api_root=<root>] [taxii_version=auto|2.0|2.1]
    | taxii2collections url=<discovery or API root URL> [account=<credential>]
                        [api_root=<URL or title>] [taxii_version=...]

Returns one row per collection: ``id``, ``title``, ``description``,
``alias``, ``can_read``, ``can_write`` (``true`` / ``false``),
``media_types`` (multivalue), the ``api_root`` URL and the negotiated
``taxii_version``.  The id or title can be used as a feed's collection.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

import sys
import time

from splunklib.searchcommands import (Configuration, GeneratingCommand, Option, dispatch,
                                      validators)

from taxii2_common.client import redact_url
from taxii2_common.diagnostics import CommandSupport, bool_str

OUTPUT_FIELDS = ("_time", "id", "title", "description", "alias", "can_read", "can_write",
                 "media_types", "api_root", "taxii_version")


def collection_row(now, coll, api_root, version):
    """Build one ordered output row for a collection dict."""
    media = [str(m) for m in (coll.get("media_types") or [])]
    row = {
        "_time": now,
        "id": str(coll.get("id") or ""),
        "title": coll.get("title") or "",
        "description": coll.get("description") or "",
        "alias": coll.get("alias") or "",
        "can_read": bool_str(coll.get("can_read")),
        "can_write": bool_str(coll.get("can_write")),
        "media_types": media if media else "",
        "api_root": redact_url(api_root) or "",
        "taxii_version": version or "",
    }
    return dict((field, row[field]) for field in OUTPUT_FIELDS)


@Configuration(distributed=False)
class Taxii2CollectionsCommand(CommandSupport, GeneratingCommand):
    """List the collections available in a TAXII 2 API root.

    ##Syntax

    | taxii2collections (feed=<name> | url=<url> [account=<name>]) [api_root=<root>]
      [taxii_version=auto|2.0|2.1]
    """

    command_name = "taxii2collections"

    feed = Option(doc="**Syntax:** **feed=***<name>* **Description:** use this feed's server.")
    url = Option(doc="**Syntax:** **url=***<url>* **Description:** discovery or API root URL.")
    account = Option(doc="**Syntax:** **account=***<name>* **Description:** credential to use.")
    api_root = Option(doc="**Syntax:** **api_root=***<url or title>* **Description:** API root "
                          "(blank = server default).")
    taxii_version = Option(
        doc="**Syntax:** **taxii_version=***auto|2.0|2.1*",
        validate=validators.Set("auto", "2.0", "2.1"))

    def _rows(self):
        feed_name, feed = self.load_target()
        client = self.make_client(feed)
        root = client.resolve_api_root(feed.get("url"), feed.get("api_root") or None)
        colls = client.list_collections(root)
        self.taxii_logger.info("command=taxii2collections feed=%s api_root=%s collections=%d",
                               feed_name or "", redact_url(root), len(colls))
        if not colls:
            self.write_warning("The API root lists no collections for this account.")
        now = time.time()
        for coll in colls:
            yield collection_row(now, coll, root, client.version)

    def generate(self):
        return self.guarded(self._rows())


if __name__ == "__main__":
    dispatch(Taxii2CollectionsCommand, sys.argv, sys.stdin, sys.stdout, __name__)
