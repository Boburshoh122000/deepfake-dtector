"""Tests for the URL-fetch guards.

These cover the SSRF/LFI surface: what schemes and addresses are reachable,
and whether transfers stay bounded.
"""

import http.server
import os
import threading
import time
import urllib.request

import pytest

import media_fetch
from media_fetch import UnsafeURLError


# --------------------------------------------------------------------------
# Scheme and address validation
# --------------------------------------------------------------------------

def test_is_url():
    assert media_fetch.is_url("http://example.com/a.jpg")
    assert media_fetch.is_url("https://example.com/a.jpg")
    assert not media_fetch.is_url("/tmp/a.jpg")
    assert not media_fetch.is_url("file:///etc/passwd")


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com/a.jpg",
        "data:text/plain;base64,aGk=",
        "gopher://example.com/",
    ],
)
def test_non_http_schemes_are_rejected(url):
    with pytest.raises(UnsafeURLError):
        media_fetch.validate_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/a.jpg",
        "http://localhost/a.jpg",
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "http://10.0.0.5/a.jpg",
        "http://192.168.1.1/a.jpg",
        "http://172.16.0.1/a.jpg",
        "http://[::1]/a.jpg",
        "http://0.0.0.0/a.jpg",
    ],
)
def test_private_and_loopback_addresses_are_rejected(url):
    with pytest.raises(UnsafeURLError):
        media_fetch.validate_url(url)


def test_public_address_is_accepted():
    # An IP literal, so this needs no DNS and no network.
    media_fetch.validate_url("http://93.184.216.34/a.jpg")


@pytest.mark.parametrize(
    "url",
    [
        # An over-long label makes getaddrinfo raise UnicodeError from the
        # idna codec, not gaierror.
        "http://" + "a" * 300 + ".com/x.jpg",
        "http://" + "a" * 70 + ".com/x.jpg",
        "http://./x.jpg",
        "http://[::]/x.jpg",
        "http://[fe80::1%25eth0]/x.jpg",
        "http://0/x.jpg",
        "http://2130706433/x.jpg",  # 127.0.0.1 in integer form
    ],
)
def test_malformed_hosts_raise_unsafeurlerror(url):
    """Every rejection must arrive as UnsafeURLError.

    Anything else reaches the caller as an unexpected exception, which the app
    can only report as a generic failure.
    """
    with pytest.raises(UnsafeURLError):
        media_fetch.validate_url(url)


def test_url_without_host_is_rejected():
    with pytest.raises(UnsafeURLError):
        media_fetch.validate_url("http:///a.jpg")


def test_opener_cannot_reach_local_files():
    """The opener must not carry urllib's file/ftp/data handlers."""
    handlers = {type(h).__name__ for h in media_fetch._build_opener().handlers}
    assert "FileHandler" not in handlers
    assert "FTPHandler" not in handlers
    assert "DataHandler" not in handlers
    assert "HTTPHandler" in handlers
    assert "HTTPSHandler" in handlers

    # By contrast, the default opener this replaces does reach file://.
    default = {type(h).__name__ for h in urllib.request.build_opener().handlers}
    assert "FileHandler" in default


# --------------------------------------------------------------------------
# Content-type allowlist
# --------------------------------------------------------------------------

def test_content_type_drives_suffix():
    assert media_fetch._suffix_for("http://x/y", "image/png") == ".png"
    assert media_fetch._suffix_for("http://x/y", "image/jpeg; charset=binary") == ".jpg"
    assert media_fetch._suffix_for("http://x/y", "video/mp4") == ".mp4"


def test_unsupported_content_type_is_rejected():
    with pytest.raises(UnsafeURLError):
        media_fetch._suffix_for("http://x/y.jpg", "text/html")


def test_extension_used_when_content_type_absent():
    assert media_fetch._suffix_for("http://x/y.MP4", None) == ".mp4"
    with pytest.raises(UnsafeURLError):
        media_fetch._suffix_for("http://x/y.exe", None)
    with pytest.raises(UnsafeURLError):
        media_fetch._suffix_for("http://x/y", None)


# --------------------------------------------------------------------------
# Transfer limits, against a real local server
# --------------------------------------------------------------------------

class _Handler(http.server.BaseHTTPRequestHandler):
    body = b"\x89PNG\r\n\x1a\n" + b"x" * 128
    send_length = True

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        if self.send_length:
            self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/media.png"
    httpd.shutdown()


@pytest.fixture
def allow_localhost(monkeypatch):
    """Skip address validation so the transfer limits can be tested locally.

    Validation itself is covered by the tests above; this exercises the code
    that runs after a URL has been accepted.
    """
    monkeypatch.setattr(media_fetch, "validate_url", lambda url: None)


def test_fetch_writes_managed_temp_file(server, allow_localhost):
    path = media_fetch.fetch_to_temp(server)
    try:
        assert os.path.exists(path)
        assert os.path.dirname(path) == media_fetch.temp_dir()
        assert path.endswith(".png")
        assert open(path, "rb").read() == _Handler.body
    finally:
        media_fetch.discard(path)


def test_declared_oversize_is_rejected_without_downloading(server, allow_localhost):
    before = set(os.listdir(media_fetch.temp_dir()))
    with pytest.raises(UnsafeURLError, match="larger than"):
        media_fetch.fetch_to_temp(server, max_bytes=10)
    assert set(os.listdir(media_fetch.temp_dir())) == before


def test_undeclared_oversize_is_rejected_mid_stream(server, allow_localhost, monkeypatch):
    """A server that omits Content-Length must still be cut off."""
    monkeypatch.setattr(_Handler, "send_length", False)
    before = set(os.listdir(media_fetch.temp_dir()))
    with pytest.raises(UnsafeURLError, match="larger than"):
        media_fetch.fetch_to_temp(server, max_bytes=10)
    # And the partial file must not be left behind.
    assert set(os.listdir(media_fetch.temp_dir())) == before


def test_failed_fetch_leaves_no_orphan(server, allow_localhost, monkeypatch):
    before = set(os.listdir(media_fetch.temp_dir()))
    monkeypatch.setattr(_Handler, "body", b"\x89PNG\r\n\x1a\n" + b"y" * 64)

    real_open = open

    def exploding_open(path, mode="r", *args, **kwargs):
        if "w" in mode and media_fetch.temp_dir() in str(path):
            raise OSError("disk full")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", exploding_open)
    with pytest.raises(OSError):
        media_fetch.fetch_to_temp(server)
    monkeypatch.undo()
    assert set(os.listdir(media_fetch.temp_dir())) == before


# --------------------------------------------------------------------------
# Temp lifecycle
# --------------------------------------------------------------------------

def test_purge_removes_only_stale_files():
    fresh = media_fetch.new_temp_path(".png")
    stale = media_fetch.new_temp_path(".png")
    os.utime(stale, (time.time() - 7200, time.time() - 7200))
    try:
        removed = media_fetch.purge_stale_temp_files(max_age_seconds=3600)
        assert removed >= 1
        assert os.path.exists(fresh)
        assert not os.path.exists(stale)
    finally:
        media_fetch.discard(fresh)
        media_fetch.discard(stale)


def test_discard_is_safe_on_missing_and_none():
    media_fetch.discard(None)
    media_fetch.discard("/tmp/definitely-not-a-real-file-xyz")
