"""SSRF-hardened media fetching, shared by the Streamlit app and the CLI.

The single source of truth for "is this URL safe to fetch, and did we fetch it
within our limits". `app.py` and `detect.py` both use it so a fix never has to
be made twice.

Residual limitation: `_assert_public_host` resolves the hostname and rejects
non-public addresses, but urllib reconnects (and re-resolves) afterwards, so a
DNS-rebinding attacker who controls an authoritative server can still win the
race. Closing that fully requires pinning the connection to the validated IP
and sending the original Host header. Deployments that treat this as in-scope
should front the fetch with an egress proxy or network policy instead.
"""

import ipaddress
import os
import socket
import tempfile
import urllib.request
from urllib.parse import urlparse

ALLOWED_SCHEMES = frozenset({"http", "https"})

# Kept in step with the `type=` allowlist on the Streamlit file uploader so the
# URL path cannot be used to smuggle in a file type uploads reject.
ALLOWED_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".mp4", ".mov", ".avi"})

CONTENT_TYPE_SUFFIXES = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "video/mp4": ".mp4",
    "video/quicktime": ".mov",
    "video/x-msvideo": ".avi",
    "video/avi": ".avi",
}

DEFAULT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_TIMEOUT = 15
_CHUNK = 64 * 1024


class FetchError(Exception):
    """A URL was rejected, or could not be fetched within our limits.

    The message is safe to show to an end user: it never carries the underlying
    exception text, which would otherwise be an SSRF success/failure oracle.
    """


def is_url(path):
    """True if `path` looks like an http(s) URL we are willing to fetch."""
    try:
        return urlparse(path).scheme in ALLOWED_SCHEMES
    except ValueError:
        return False


def _assert_public_host(host):
    """Reject hosts that resolve to anything but a public unicast address."""
    if not host:
        raise FetchError("URL has no host.")

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception:
        # Not just gaierror: an over-long or malformed hostname raises
        # UnicodeError from the idna codec. Anything that escapes here would
        # reach the UI as a traceback, so everything is funnelled into
        # FetchError.
        raise FetchError("Could not resolve the host in that URL.")

    if not infos:
        raise FetchError("Could not resolve the host in that URL.")

    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except ValueError:
            # Fail closed: an address we cannot parse is one we cannot clear.
            raise FetchError("Could not resolve the host in that URL.")
        if (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_multicast
            or address.is_unspecified
        ):
            raise FetchError("That URL points at a private or internal address.")


def validate_url(url):
    """Raise `FetchError` unless `url` is an http(s) URL on a public host."""
    try:
        parsed = urlparse(url)
    except Exception:
        raise FetchError("That is not a valid URL.")

    if parsed.scheme not in ALLOWED_SCHEMES:
        raise FetchError("Only http:// and https:// URLs are supported.")

    _assert_public_host(parsed.hostname)
    return parsed


class _ValidatingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-run the full URL check on every redirect hop.

    Without this, a scheme/host check on the initial URL is bypassed by any
    server that answers with a 302 to `file://` or to an internal address.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener():
    """An opener that can only speak http and https.

    Not `build_opener`: that *adds* to the default handler set, so FileHandler,
    FTPHandler and DataHandler survive — which is exactly what made
    `file:///proc/self/environ` reachable. The handler list here is exhaustive,
    and UnknownHandler fails closed on anything else.
    """
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler,
        urllib.request.UnknownHandler,
        urllib.request.HTTPHandler,
        urllib.request.HTTPSHandler,
        urllib.request.HTTPDefaultErrorHandler,
        _ValidatingRedirectHandler,
        urllib.request.HTTPErrorProcessor,
    ):
        opener.add_handler(handler())
    return opener


_OPENER = _build_opener()


def _suffix_for(parsed, content_type):
    """Pick an allowed file suffix, preferring the URL path over Content-Type."""
    suffix = os.path.splitext(os.path.basename(parsed.path))[1].lower()
    if suffix in ALLOWED_SUFFIXES:
        return suffix

    mimetype = (content_type or "").split(";")[0].strip().lower()
    if mimetype in CONTENT_TYPE_SUFFIXES:
        return CONTENT_TYPE_SUFFIXES[mimetype]

    raise FetchError(
        "That URL is not a supported media type. "
        "Supported: " + ", ".join(sorted(ALLOWED_SUFFIXES)) + "."
    )


def download_media(url, max_bytes=DEFAULT_MAX_BYTES, timeout=DEFAULT_TIMEOUT):
    """Fetch `url` to a temp file and return its path.

    Enforces: http(s) only, public hosts only (initial URL and every redirect),
    a supported media type, a byte cap, and a socket timeout. Raises
    `FetchError` with a user-safe message on any rejection; never leaves a
    partial or orphaned temp file behind.
    """
    parsed = validate_url(url)

    # No forged User-Agent: impersonating a browser on an attacker-supplied
    # fetch defeats third parties' own abuse controls.
    request = urllib.request.Request(url, headers={"User-Agent": "deepfake-detector/1.0"})

    try:
        response = _OPENER.open(request, timeout=timeout)
    except FetchError:
        raise
    except Exception:
        raise FetchError("Could not fetch that URL.")

    with response:
        declared = response.headers.get("Content-Length")
        if declared is not None:
            try:
                if int(declared) > max_bytes:
                    raise FetchError(
                        f"That file is larger than the {max_bytes // (1024 * 1024)} MB limit."
                    )
            except ValueError:
                pass  # Unparseable header; the streaming cap below still applies.

        suffix = _suffix_for(parsed, response.headers.get("Content-Type"))

        # Created only once the response is known to be acceptable, so a
        # rejected fetch cannot orphan an empty temp file.
        handle, path = tempfile.mkstemp(suffix=suffix)
        written = 0
        try:
            with os.fdopen(handle, "wb") as out:
                while True:
                    chunk = response.read(_CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise FetchError(
                            f"That file is larger than the {max_bytes // (1024 * 1024)} MB limit."
                        )
                    out.write(chunk)
        except Exception:
            os.unlink(path)
            raise

    if written == 0:
        os.unlink(path)
        raise FetchError("That URL returned an empty file.")

    return path
