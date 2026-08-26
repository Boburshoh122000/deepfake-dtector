"""Streamlit front end for Reality Defender deepfake detection.

Security posture:
  * No credential is ever prefilled into a widget — widget defaults are pushed
    to every visitor's browser over the WebSocket, so `value=<secret>` is a
    disclosure, not a convenience.
  * URL fetching goes through `safe_fetch`, which is http(s)-only, rejects
    private/internal destinations, re-validates redirects, and caps size/time.
  * Every temp file this app creates is tracked and deleted.
"""

import concurrent.futures
import hashlib
import logging
import os
import tempfile
import time

import nest_asyncio
import streamlit as st
from realitydefender import RealityDefender

import safe_fetch
from safe_fetch import FetchError

# Retained rather than removed: the SDK is driven from a worker thread (which
# has no running loop of its own), so this should be unnecessary — but that
# cannot be confirmed without live API access, and the patch is harmless.
nest_asyncio.apply()

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)
logger = logging.getLogger("deepfake-detector")

TEMP_PREFIX = "dfd_"
TEMP_MAX_AGE_SECONDS = 60 * 60
SCAN_TIMEOUT_SECONDS = 180
UPLOAD_TYPES = ["png", "jpg", "jpeg", "mp4", "mov", "avi"]

# Abuse limits, applied whenever a scan is billed to the operator's key.
SESSION_SCAN_LIMIT = 10
SESSION_WINDOW_SECONDS = 60 * 60
GLOBAL_DAILY_SCAN_LIMIT = 200


# --- configuration ---------------------------------------------------------


def _config(name, default=None):
    """Read a setting from Streamlit secrets, then the environment.

    `st.secrets` raises if no secrets file exists at all, which is the normal
    case for a local run, so the lookup is guarded.
    """
    try:
        if name in st.secrets:
            return st.secrets[name]
    except Exception:
        pass
    return os.getenv(name, default)


# Resolved server-side only. This value is never handed to a widget.
SERVER_API_KEY = _config("REALITY_DEFENDER_API_KEY")

# When true, the server key is not used for visitor scans at all and each
# visitor must supply their own. Set this for any public deployment.
REQUIRE_VISITOR_KEY = str(_config("REQUIRE_VISITOR_KEY", "false")).lower() in (
    "1",
    "true",
    "yes",
)


# --- temp file lifecycle ---------------------------------------------------


def _sweep_stale_temps():
    """Delete temp files this app left behind in earlier sessions.

    Streamlit Cloud shares one disk across every visitor and the process can be
    torn down mid-session, so tracked cleanup alone cannot be complete.
    """
    cutoff = time.time() - TEMP_MAX_AGE_SECONDS
    directory = tempfile.gettempdir()
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        if not name.startswith(TEMP_PREFIX):
            continue
        path = os.path.join(directory, name)
        try:
            if os.path.getmtime(path) < cutoff:
                os.unlink(path)
        except OSError:
            pass


def _discard_temp(state_key):
    """Delete the temp file recorded under `state_key`, if any."""
    path = st.session_state.pop(state_key, None)
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            logger.warning("could not remove temp file")


def _store_temp(state_key, path):
    """Record a new temp file under `state_key`, deleting the one it replaces."""
    _discard_temp(state_key)
    st.session_state[state_key] = path


# --- rate limiting ---------------------------------------------------------


@st.cache_resource
def _global_counter():
    """Process-wide scan counter. Deliberately shared across all sessions."""
    return {"day": None, "count": 0}


def _check_rate_limits():
    """Return an error message if this scan should be refused, else None."""
    now = time.time()

    recent = [t for t in st.session_state.get("scan_times", []) if now - t < SESSION_WINDOW_SECONDS]
    st.session_state.scan_times = recent
    if len(recent) >= SESSION_SCAN_LIMIT:
        return f"Scan limit reached ({SESSION_SCAN_LIMIT} per hour). Please try again later."

    counter = _global_counter()
    today = time.strftime("%Y-%m-%d", time.gmtime(now))
    if counter["day"] != today:
        counter["day"], counter["count"] = today, 0
    if counter["count"] >= GLOBAL_DAILY_SCAN_LIMIT:
        return "This app has reached its daily scan limit. Please try again tomorrow."

    return None


def _record_scan():
    st.session_state.scan_times = st.session_state.get("scan_times", []) + [time.time()]
    counter = _global_counter()
    counter["count"] += 1


# --- scanning --------------------------------------------------------------


def scan_file(file_path, api_key):
    """Run one detection, off the Streamlit thread, with a hard timeout.

    The client is built inside the worker rather than cached: `st.cache_resource`
    is process-wide, so caching it would retain every visitor-supplied key in
    memory for the life of the process and share one client across sessions.
    """

    def _run_scan():
        return RealityDefender(api_key=api_key).detect_file(file_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_run_scan)
        return future.result(timeout=SCAN_TIMEOUT_SECONDS)


def _clear_result():
    st.session_state.scan_result = None
    st.session_state.scan_label = None


def _reset_all():
    _discard_temp("upload_temp_path")
    _discard_temp("url_temp_path")
    for key in ("upload_digest", "upload_name", "url_source", "scan_result", "scan_label"):
        st.session_state.pop(key, None)


# --- page ------------------------------------------------------------------

st.set_page_config(page_title="Deepfake Detector", page_icon="🛡️")

if "initialised" not in st.session_state:
    _sweep_stale_temps()
    st.session_state.initialised = True
st.session_state.setdefault("scan_result", None)
st.session_state.setdefault("scan_label", None)

_, header, _ = st.columns([1, 2, 1])
with header:
    st.title("🛡️ Deepfake Detector")
    st.caption("Powered by Reality Defender")

with st.sidebar:
    st.header("⚙️ Settings")
    visitor_key = st.text_input(
        "Reality Defender API key",
        type="password",
        placeholder="Required" if REQUIRE_VISITOR_KEY else "Optional — overrides the app's key",
        help="Your key is used for this session only. It is never stored or logged.",
    ).strip()

    st.divider()
    st.info(
        """
        **How it works:**
        1. Upload a file or paste a URL.
        2. AI scans for manipulation traces.
        3. View the authenticity score.
        """
    )
    st.warning(
        """
        **Privacy:** media you submit is uploaded to Reality Defender, a
        third-party service, for analysis, and is written to this server's disk
        until the scan finishes. Do not submit media you are not permitted to
        share, including other people's biometric or personal data.
        """
    )

effective_key = visitor_key or (None if REQUIRE_VISITOR_KEY else SERVER_API_KEY)
using_server_key = bool(effective_key) and not visitor_key

st.markdown("### 1. Choose Input Source")
source = st.radio(
    "Input source",
    ["📂 File upload", "🔗 URL"],
    horizontal=True,
    label_visibility="collapsed",
)

file_to_scan = None
scan_label = None

if source == "📂 File upload":
    uploaded = st.file_uploader("Drop an image or video here", type=UPLOAD_TYPES)
    if uploaded is not None:
        payload = uploaded.getvalue()
        digest = hashlib.sha256(payload).hexdigest()

        # Keyed on content, not filename: two different files sharing a name
        # must not reuse each other's temp file.
        if st.session_state.get("upload_digest") != digest:
            handle, path = tempfile.mkstemp(
                prefix=TEMP_PREFIX, suffix=os.path.splitext(uploaded.name)[1].lower()
            )
            with os.fdopen(handle, "wb") as out:
                out.write(payload)
            _store_temp("upload_temp_path", path)
            st.session_state.upload_digest = digest
            st.session_state.upload_name = uploaded.name
            _clear_result()

        file_to_scan = st.session_state.get("upload_temp_path")
        scan_label = uploaded.name
        st.success(f"Loaded: `{uploaded.name}`")
        with st.expander("Preview"):
            if uploaded.type and uploaded.type.startswith("image"):
                st.image(uploaded, use_container_width=True)
            else:
                st.video(uploaded)
else:
    url_input = st.text_input("Paste an image or video URL").strip()
    if url_input and st.button("Fetch URL", type="secondary"):
        fetch_error = None
        with st.status("Downloading media...", expanded=True) as status:
            try:
                path = safe_fetch.download_media(url_input)
            except FetchError as exc:
                fetch_error = str(exc)
                logger.info("url fetch rejected: %s", exc)
                status.update(label="Download failed", state="error", expanded=False)
            except Exception:
                # safe_fetch funnels everything into FetchError; this is the
                # backstop so an unforeseen escape cannot render a traceback.
                fetch_error = "Could not fetch that URL."
                logger.exception("url fetch failed unexpectedly")
                status.update(label="Download failed", state="error", expanded=False)
            else:
                _store_temp("url_temp_path", path)
                st.session_state.url_source = url_input
                _clear_result()
                status.update(label="Download complete!", state="complete", expanded=False)

        # Rendered outside the status container so the reason stays visible
        # once the container collapses.
        if fetch_error:
            st.error(fetch_error)

    if url_input and st.session_state.get("url_source") == url_input:
        file_to_scan = st.session_state.get("url_temp_path")
        scan_label = url_input
        st.success("Ready to scan URL media")

st.markdown("---")

if file_to_scan:
    st.markdown("### 2. Analyze")
    if st.button("🚀 Start Detection", type="primary", use_container_width=True):
        limit_message = _check_rate_limits() if using_server_key else None

        if not effective_key:
            st.error(
                "⚠️ Enter your Reality Defender API key in the sidebar."
                if REQUIRE_VISITOR_KEY
                else "⚠️ No API key is configured. Set REALITY_DEFENDER_API_KEY, "
                "or enter a key in the sidebar."
            )
        elif limit_message:
            st.error(f"⚠️ {limit_message}")
        else:
            with st.status("Analyzing media...", expanded=True) as status:
                st.write("Uploading and scanning...")
                try:
                    result = scan_file(file_to_scan, effective_key)
                except concurrent.futures.TimeoutError:
                    logger.warning("scan timed out after %ss", SCAN_TIMEOUT_SECONDS)
                    st.error("The scan timed out. Please try again.")
                    status.update(label="Analysis failed", state="error")
                except Exception:
                    # Logged with detail, shown without: the exception text
                    # carries internal paths and upstream account information.
                    logger.exception("scan failed")
                    st.error("The scan could not be completed. Please try again.")
                    status.update(label="Analysis failed", state="error")
                else:
                    if using_server_key:
                        _record_scan()
                    logger.info("scan completed: status=%s", (result or {}).get("status"))
                    st.session_state.scan_result = result
                    st.session_state.scan_label = scan_label
                    status.update(label="Analysis complete!", state="complete", expanded=False)

if st.session_state.scan_result:
    result = st.session_state.scan_result
    status_text = result.get("status") or "UNKNOWN"

    raw_score = result.get("score")
    score = float(raw_score) if isinstance(raw_score, (int, float)) else None

    st.markdown("### 3. Results")
    st.caption(f"Result for: `{st.session_state.scan_label}`")

    if status_text == "AUTHENTIC":
        st.success(f"## ✅ {status_text}")
    elif status_text == "FAKE":
        st.error(f"## 🚨 {status_text}")
    else:
        st.warning(f"## ⚠️ {status_text}")

    left, right = st.columns(2)
    with left:
        st.metric("Manipulation Score", "—" if score is None else f"{score:.2%}")
        st.caption("0% = Real, 100% = Fake")
    with right:
        if score is None:
            st.caption("No score was returned for this file.")
        else:
            st.progress(min(1.0, max(0.0, score)))

    models = result.get("models")
    if models:
        with st.expander("🔍 Per-model breakdown"):
            for model in models:
                if not isinstance(model, dict):
                    continue
                model_score = model.get("score")
                st.write(
                    f"**{model.get('name', 'model')}** — {model.get('status', 'UNKNOWN')}"
                    + (
                        f" ({float(model_score):.2%})"
                        if isinstance(model_score, (int, float))
                        else ""
                    )
                )

    if st.button("Start Over", type="secondary"):
        _reset_all()
        st.rerun()
