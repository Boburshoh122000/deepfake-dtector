"""Safe fetching of user-supplied media URLs.

Shared by app.py and detect.py so the two entry points cannot drift apart.

The URL box of a public app is an SSRF primitive: whatever a stranger types,
the server fetches. Everything here exists to keep that to ordinary public
http(s) media:

* only ``http``/``https`` reach the network -- the opener is built by hand so
  that urllib's default ``file://``/``ftp://``/``data:`` handlers are absent;
* the resolved address must be a public unicast address, re-checked on every
  redirect hop;
* transfers are bounded in both time and bytes;
* the content type must be one of the media types the app actually scans.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
import tempfile
import time
import urllib.request
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

ALLOWED_SCHEMES = frozenset({"http", "https"})

# Content types the detector accepts, mapped to the suffix we store them under.
ALLOWED_CONTENT_TYPES = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "video/mp4": ".mp4",
    "video/quicktime": ".mov",
    "video/x-msvideo": ".avi",
    "video/avi": ".avi",
}
ALLOWED_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".mp4", ".mov", ".avi"})

MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 20
CHUNK_SIZE = 64 * 1024

USER_AGENT = "deepfake-dtector/1.0 (+https://github.com/Boburshoh122000/deepfake-dtector)"

TEMP_DIR_NAME = "deepfake_detector"
TEMP_MAX_AGE_SECONDS = 30 * 60


class UnsafeURLError(ValueError):
    """The URL is not an ordinary, public, http(s) media URL."""


def is_url(path: str) -> bool:
    """True if *path* looks like an http(s) URL rather than a local path."""
    return path.startswith("http://") or path.startswith("https://")


# --------------------------------------------------------------------------
# Managed temp storage
# --------------------------------------------------------------------------

def temp_dir() -> str:
    """Directory holding every temp file this app creates.

    Keeping them together is what makes :func:`purge_stale_temp_files`
    possible -- and safe, since it will never touch anything else in /tmp.
    """
    path = os.path.join(tempfile.gettempdir(), TEMP_DIR_NAME)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def new_temp_path(suffix: str) -> str:
    """Create an empty temp file in the managed directory and return its path."""
    fd, path = tempfile.mkstemp(suffix=suffix, dir=temp_dir())
    os.close(fd)
    return path


def discard(path: str | None) -> None:
    """Delete *path* if it exists, never raising."""
    if not path:
        return
    try:
        os.remove(path)
    except OSError:
        logger.debug("could not remove temp file", exc_info=True)


def purge_stale_temp_files(max_age_seconds: int = TEMP_MAX_AGE_SECONDS) -> int:
    """Delete managed temp files older than *max_age_seconds*.

    On a shared host, sessions end without warning and their temp files would
    otherwise accumulate forever. Returns the number of files removed.
    """
    removed = 0
    cutoff = time.time() - max_age_seconds
    try:
        entries = os.scandir(temp_dir())
    except OSError:
        return 0
    with entries:
        for entry in entries:
            try:
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    os.remove(entry.path)
                    removed += 1
            except OSError:
                continue
    if removed:
        logger.info("purged %d stale temp file(s)", removed)
    return removed


# --------------------------------------------------------------------------
# URL validation
# --------------------------------------------------------------------------

def _assert_public_address(host: str) -> None:
    """Reject hosts that resolve to anything but a public unicast address."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception as exc:
        # Deliberately broader than socket.gaierror: an over-long or otherwise
        # malformed label makes the idna codec raise UnicodeError instead, and
        # that would escape as an unexpected exception rather than a rejection
        # the caller can report.
        raise UnsafeURLError(f"could not resolve host: {host}") from exc

    if not infos:
        raise UnsafeURLError(f"could not resolve host: {host}")

    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except ValueError as exc:
            # Fail closed: an address we cannot parse is one we cannot clear.
            raise UnsafeURLError(f"could not resolve host: {host}") from exc
        if (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_multicast
            or address.is_unspecified
        ):
            # Covers cloud metadata (169.254.169.254), localhost and RFC1918.
            raise UnsafeURLError(f"host resolves to a non-public address: {host}")


def validate_url(url: str) -> None:
    """Raise :class:`UnsafeURLError` unless *url* is a public http(s) URL.

    Note on TOCTOU: the name is resolved here and again by the connection,
    so a hostile DNS server could in principle answer differently the second
    time (DNS rebinding). Closing that fully means pinning the connection to
    the address validated here; the size, time and content-type limits below
    are what bound the damage in the meantime.
    """
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise UnsafeURLError("not a valid URL") from exc
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError(
            f"unsupported URL scheme {parsed.scheme!r}; only http and https are allowed"
        )
    if not parsed.hostname:
        raise UnsafeURLError("URL has no host")
    _assert_public_address(parsed.hostname)


class _ValidatingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validate the target of every redirect hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener() -> urllib.request.OpenerDirector:
    """An opener that speaks http(s) and nothing else.

    ``urllib.request.build_opener`` would also install FileHandler, FTPHandler
    and DataHandler, which is how ``file:///etc/passwd`` becomes reachable from
    a URL box. Constructing the director by hand leaves them out entirely, so
    the scheme check in :func:`validate_url` is belt as well as braces.
    """
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(_ValidatingRedirectHandler())
    return opener


def _suffix_for(url: str, content_type: str | None) -> str:
    """Pick a storage suffix, rejecting anything that is not scannable media.

    The upload tab restricts types via ``st.file_uploader``; without this the
    URL tab would be a way straight past that allowlist.
    """
    if content_type:
        base = content_type.split(";", 1)[0].strip().lower()
        if base in ALLOWED_CONTENT_TYPES:
            return ALLOWED_CONTENT_TYPES[base]
        if base:
            raise UnsafeURLError(f"unsupported content type: {base}")

    suffix = os.path.splitext(urlparse(url).path)[1].lower()
    if suffix in ALLOWED_SUFFIXES:
        return suffix
    raise UnsafeURLError(
        "could not determine a supported media type for this URL "
        "(expected one of: " + ", ".join(sorted(ALLOWED_SUFFIXES)) + ")"
    )


def fetch_to_temp(
    url: str,
    *,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    timeout: int = DOWNLOAD_TIMEOUT_SECONDS,
) -> str:
    """Download *url* into a managed temp file and return its path.

    Raises :class:`UnsafeURLError` if the URL is not public http(s) media or
    exceeds *max_bytes*. The temp file is removed if anything goes wrong, so a
    failed fetch never leaves an orphan behind.
    """
    validate_url(url)

    request = urllib.request.Request(url, data=None, headers={"User-Agent": USER_AGENT})
    opener = _build_opener()

    with opener.open(request, timeout=timeout) as response:
        suffix = _suffix_for(url, response.headers.get("Content-Type"))

        declared = response.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise UnsafeURLError(
                f"file is larger than the {max_bytes // (1024 * 1024)} MB limit"
            )

        path = new_temp_path(suffix)
        written = 0
        try:
            with open(path, "wb") as out_file:
                while True:
                    chunk = response.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise UnsafeURLError(
                            f"file is larger than the {max_bytes // (1024 * 1024)} MB limit"
                        )
                    out_file.write(chunk)
        except BaseException:
            discard(path)
            raise

    logger.info("fetched %d bytes from user-supplied URL", written)
    return path
