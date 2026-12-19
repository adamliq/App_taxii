"""REST endpoint ``licoryx_taxii_api_roots`` (list only): API roots of a TAXII
server, for the "API root" dropdown of the feed form.

Query parameters: ``url`` (discovery or API root URL), ``account``
(credential name, optional), ``taxii_version`` (auto/2.0/2.1), ``use_proxy``.
See ``taxii2_rh_lookup.py``.
"""

import import_declare_test  # noqa: F401 - puts the vendored lib/ on sys.path

from taxii2_common import lookup
from taxii2_rh_lookup import LookupHandler, main


class Taxii2ApiRootsHandler(LookupHandler):
    KIND = lookup.API_ROOTS
    WHAT = "API roots"


if __name__ == "__main__":
    main(Taxii2ApiRootsHandler)
