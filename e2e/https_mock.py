"""Run tests/mock_taxii_server.py as a standalone HTTPS TAXII server.

Intended to run inside the Splunk container (``splunk cmd python3`` or the
container's python3) for the end-to-end harness, but works anywhere::

    python3 https_mock.py --cert server.pem --key server.key --port 8443

Serves TAXII 2.1 discovery at ``/taxii2/`` and 2.0 at ``/taxii/`` (version
"both"), Basic auth, and N indicators in the "Indicators" collection plus the
unreadable "Restricted" collection.  Advertised URLs use ``--public-host``
(default ``localhost``) so they match the certificate's name.
"""

import argparse
import datetime
import os
import signal
import ssl
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # mock_taxii_server.py is copied next to this file

from mock_taxii_server import MockTaxiiServer, _ThreadingHTTPServer, _TaxiiHandler  # noqa: E402


class FixedPortMock(MockTaxiiServer):
    """MockTaxiiServer bound to a fixed address that advertises a public host."""

    def __init__(self, bind, port, public_host, **kwargs):
        MockTaxiiServer.__init__(self, **kwargs)
        self._bind = bind
        self._fixed_port = port
        self.public_host = public_host

    def start(self):
        handler = type("BoundHandler", (_TaxiiHandler,), {"mock": self})
        _ThreadingHTTPServer.allow_reuse_address = True
        self._httpd = _ThreadingHTTPServer((self._bind, self._fixed_port), handler)
        self._httpd.socket = self.ssl_context.wrap_socket(self._httpd.socket, server_side=True)
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        kwargs={"poll_interval": 0.2})
        self._thread.daemon = True
        self._thread.start()
        return self

    @property
    def url(self):
        return "https://{0}:{1}".format(self.public_host, self._fixed_port)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cert", required=True, help="server certificate PEM (chain)")
    ap.add_argument("--key", required=True, help="server private key PEM")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--public-host", default="localhost")
    ap.add_argument("--username", default="taxii")
    ap.add_argument("--password", default="taxiipass")
    ap.add_argument("--num-objects", type=int, default=50)
    ap.add_argument("--version", default="both", choices=("2.0", "2.1", "both"))
    ap.add_argument("--page-size", type=int, default=20)
    args = ap.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)

    # Recent date_added values so the feed's default initial lookback
    # (30 days) picks everything up on the first poll.
    base = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2)
    srv = FixedPortMock(args.bind, args.port, args.public_host,
                        version=args.version, auth="basic",
                        username=args.username, password=args.password,
                        num_objects=args.num_objects, other_types=True,
                        base_date=base, max_page_size=args.page_size,
                        ssl_context=ctx)
    srv.start()
    sys.stdout.write("mock TAXII server: discovery {0}/taxii2/ (2.1) and {0}/taxii/ (2.0), "
                     "{1} objects\n".format(srv.url, args.num_objects))
    sys.stdout.flush()

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    while not stop.wait(1):
        pass
    srv.stop()


if __name__ == "__main__":
    main()
