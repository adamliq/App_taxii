"""Shared pytest fixtures for licoryx_taxii unit tests (no Splunk needed).

* Puts ``licoryx_taxii/package/bin`` (for ``taxii2_common``) and ``tests/`` (for
  ``mock_taxii_server``) on ``sys.path``.
* ``mock_server_21`` / ``mock_server_20``: running :class:`MockTaxiiServer`
  instances (TAXII 2.1 / 2.0, anonymous, 25 objects, page cap 10).
* ``no_sleep``: a callable recorder to pass as ``TaxiiClient(sleep=...)``;
  it never sleeps and keeps the requested delays in ``no_sleep.calls``.
* ``tls_material``: session-scoped CA / server / client certificates
  generated with the ``openssl`` CLI (tests using it are skipped when
  ``openssl`` is unavailable).
"""

import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
BIN = os.path.join(REPO, "licoryx_taxii", "package", "bin")

for _path in (BIN, HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from mock_taxii_server import MockTaxiiServer  # noqa: E402


class SleepRecorder(object):
    """Drop-in replacement for ``time.sleep`` that only records delays."""

    def __init__(self):
        self.calls = []

    def __call__(self, seconds):
        self.calls.append(seconds)


@pytest.fixture
def no_sleep():
    return SleepRecorder()


@pytest.fixture
def mock_server_21():
    with MockTaxiiServer(version="2.1", num_objects=25, max_page_size=10) as srv:
        yield srv


@pytest.fixture
def mock_server_20():
    with MockTaxiiServer(version="2.0", num_objects=25, max_page_size=10) as srv:
        yield srv


def _openssl(*args, **kwargs):
    subprocess.run(("openssl",) + args, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, **kwargs)


class TlsMaterial(object):
    """Paths and PEM text of generated test certificates."""

    def __init__(self, directory):
        self.dir = directory

    def path(self, name):
        return os.path.join(self.dir, name)

    def read(self, name):
        with open(self.path(name)) as handle:
            return handle.read()

    @property
    def ca_pem(self):
        return self.read("ca.crt")

    @property
    def other_ca_pem(self):
        return self.read("other_ca.crt")

    @property
    def client_cert_pem(self):
        return self.read("client.crt")

    @property
    def client_key_pem(self):
        return self.read("client.key")

    def server_context(self, require_client_cert=False):
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.path("server.crt"), self.path("server.key"))
        if require_client_cert:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(self.path("ca.crt"))
        return ctx


@pytest.fixture(scope="session")
def tls_material(tmp_path_factory):
    """Generate a test CA, a server cert for 127.0.0.1 and a client cert."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")
    d = str(tmp_path_factory.mktemp("tls"))
    leaf_ext = os.path.join(d, "leaf.ext")
    with open(leaf_ext, "w") as f:
        f.write("[server]\nbasicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
                "[client]\nbasicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=clientAuth\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    try:
        for ca in ("ca", "other_ca"):
            _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                     "-subj", "/CN=licoryx_taxii Test {0}".format(ca),
                     "-keyout", os.path.join(d, ca + ".key"),
                     "-out", os.path.join(d, ca + ".crt"),
                     "-addext", "basicConstraints=critical,CA:TRUE",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                     "-addext", "subjectKeyIdentifier=hash")
        for leaf in ("server", "client"):
            _openssl("req", "-newkey", "rsa:2048", "-nodes",
                     "-subj", "/CN={0}".format("127.0.0.1" if leaf == "server" else "taxii-client"),
                     "-keyout", os.path.join(d, leaf + ".key"),
                     "-out", os.path.join(d, leaf + ".csr"))
            _openssl("x509", "-req", "-in", os.path.join(d, leaf + ".csr"),
                     "-CA", os.path.join(d, "ca.crt"), "-CAkey", os.path.join(d, "ca.key"),
                     "-CAcreateserial", "-days", "30",
                     "-extfile", leaf_ext, "-extensions", leaf,
                     "-out", os.path.join(d, leaf + ".crt"))
    except (subprocess.CalledProcessError, OSError) as exc:
        pytest.skip("could not generate test certificates: {0}".format(exc))
    return TlsMaterial(d)
