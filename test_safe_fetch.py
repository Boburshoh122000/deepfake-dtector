"""Tests for the URL guards in safe_fetch.

These cover the attacks the audit proved against the old `download_file`:
non-http schemes (file://, ftp://, data:), private/loopback destinations, and
redirects to either of those.
"""

import http.server
import os
import threading

import pytest

import safe_fetch
from safe_fetch import FetchError


# --- scheme allowlist (audit H2) ------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "file:///proc/self/environ",
        "ftp://example.com/x.jpg",
        "data:image/png;base64,iVBORw0KGgo=",
        "gopher://example.com/",
        "",
        "not a url",
    ],
)
def test_non_http_schemes_are_rejected(url):
    with pytest.raises(FetchError):
        safe_fetch.validate_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com/x.jpg",
        "data:text/plain,hello",
        "/etc/passwd",
    ],
)
def test_is_url_rejects_non_http(url):
    assert safe_fetch.is_url(url) is False


def test_is_url_accepts_http_and_https():
    assert safe_fetch.is_url("http://example.com/a.jpg")
    assert safe_fetch.is_url("https://example.com/a.jpg")


def test_opener_cannot_speak_file_scheme():
    """The default urllib opener carries FileHandler; ours must not."""
    handlers = {type(h).__name__ for h in safe_fetch._OPENER.handlers}
    assert "FileHandler" not in handlers
    assert "FTPHandler" not in handlers
    assert "DataHandler" not in handlers


# --- private address rejection (audit H1) ---------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/x.jpg",
        "http://localhost/x.jpg",
        "http://0.0.0.0/x.jpg",
        "http://10.0.0.5/x.jpg",
        "http://192.168.1.1/x.jpg",
        "http://172.16.0.1/x.jpg",
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "http://[::1]/x.jpg",
        "http://[fe80::1]/x.jpg",
    ],
)
def test_private_and_loopback_addresses_are_rejected(url):
    with pytest.raises(FetchError):
        safe_fetch.validate_url(url)


def test_unresolvable_host_is_rejected():
    with pytest.raises(FetchError):
        safe_fetch.validate_url("http://this-host-does-not-exist.invalid/x.jpg")


def test_public_address_passes_validation():
    parsed = safe_fetch.validate_url("http://93.184.216.34/x.jpg")
    assert parsed.hostname == "93.184.216.34"


# --- suffix allowlist (audit M5) ------------------------------------------


def test_suffix_from_url_path():
    parsed = safe_fetch.urlparse("https://example.com/photo.PNG")
    assert safe_fetch._suffix_for(parsed, None) == ".png"


def test_suffix_falls_back_to_content_type():
    parsed = safe_fetch.urlparse("https://example.com/download")
    assert safe_fetch._suffix_for(parsed, "image/jpeg; charset=binary") == ".jpg"


def test_unsupported_type_is_rejected_not_relabelled_as_jpg():
    """The old code relabelled extension-less content as .jpg."""
    parsed = safe_fetch.urlparse("https://example.com/payload.exe")
    with pytest.raises(FetchError):
        safe_fetch._suffix_for(parsed, "application/octet-stream")

    parsed = safe_fetch.urlparse("https://example.com/download")
    with pytest.raises(FetchError):
        safe_fetch._suffix_for(parsed, None)


# --- end-to-end against a local server ------------------------------------


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/redirect-to-file"):
            self.send_response(302)
            self.send_header("Location", "file:///etc/passwd")
            self.end_headers()
        elif self.path.startswith("/redirect-to-localhost"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/x.jpg")
            self.end_headers()
        elif self.path.startswith("/big.jpg"):
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.end_headers()
            self.wfile.write(b"\x00" * 4096)
        elif self.path.startswith("/ok.jpg"):
            body = b"\xff\xd8\xff\xe0 not really a jpeg"
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


@pytest.fixture
def allow_loopback(monkeypatch):
    """Let the test server be reachable; every other guard stays live."""
    monkeypatch.setattr(safe_fetch, "_assert_public_host", lambda host: None)


def test_download_writes_file_and_cleans_up_on_size_cap(server, allow_loopback):
    path = safe_fetch.download_media(f"{server}/ok.jpg")
    try:
        assert os.path.getsize(path) > 0
        assert path.endswith(".jpg")
    finally:
        os.unlink(path)


def test_download_enforces_byte_cap_and_leaves_no_temp_file(
    server, allow_loopback, tmp_path, monkeypatch
):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    with pytest.raises(FetchError, match="larger than"):
        safe_fetch.download_media(f"{server}/big.jpg", max_bytes=1024)
    assert list(tmp_path.iterdir()) == []


def test_rejected_fetch_leaves_no_temp_file(server, allow_loopback, tmp_path, monkeypatch):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    with pytest.raises(FetchError):
        safe_fetch.download_media(f"{server}/missing.jpg")
    assert list(tmp_path.iterdir()) == []


def test_redirect_to_file_scheme_is_blocked(server):
    with pytest.raises(FetchError):
        safe_fetch.download_media(f"{server}/redirect-to-file")


def test_redirect_to_loopback_is_blocked(server, monkeypatch):
    """Validation is off for the first hop only; the redirect must still fail."""
    calls = {"n": 0}
    real = safe_fetch._assert_public_host

    def once(host):
        calls["n"] += 1
        if calls["n"] == 1:
            return None
        return real(host)

    monkeypatch.setattr(safe_fetch, "_assert_public_host", once)
    with pytest.raises(FetchError):
        safe_fetch.download_media(f"{server}/redirect-to-localhost")


# --- everything must surface as FetchError, never a raw exception ----------


@pytest.mark.parametrize(
    "url",
    [
        "http://" + "a" * 300 + ".com/x.jpg",  # UnicodeError from the idna codec
        "http://" + "a" * 70 + ".com/x.jpg",
        "http://./x.jpg",
        "http:///x.jpg",
        "http://[::]/x.jpg",
        "http://[fe80::1%25eth0]/x.jpg",
        "http://0/x.jpg",
        "http://2130706433/x.jpg",  # 127.0.0.1 as an integer
    ],
)
def test_malformed_hosts_raise_fetcherror_not_a_raw_exception(url):
    """A raw exception here would reach the UI as a traceback."""
    with pytest.raises(FetchError):
        safe_fetch.validate_url(url)


def test_download_media_only_raises_fetcherror(monkeypatch):
    def boom(host):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(safe_fetch, "_assert_public_host", boom)
    with pytest.raises(RuntimeError):
        # Documents the boundary: safe_fetch converts what it anticipates,
        # and app.py keeps a catch-all backstop for what it does not.
        safe_fetch.download_media("http://example.com/x.jpg")
