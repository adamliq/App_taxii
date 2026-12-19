"""REST endpoint ``licoryx_taxii_collections`` (list only): collections of a
TAXII API root, for the "Collection" dropdown of the feed form.

Query parameters: ``url``, ``account``, ``taxii_version``, ``use_proxy`` and
``api_root`` (blank = the server's default API root).  Labels are
``"Title (id)"`` (with " - no read access" for ``can_read: false``), values
are collection ids.  See ``taxii2_rh_lookup.py``.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

from taxii2_common import lookup
from taxii2_rh_lookup import LookupHandler, main


class Taxii2CollectionsHandler(LookupHandler):
    KIND = lookup.COLLECTIONS
    WHAT = "collections"


if __name__ == "__main__":
    main(Taxii2CollectionsHandler)
