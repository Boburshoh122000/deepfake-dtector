"""Streamlit front end for Reality Defender deepfake detection."""

import concurrent.futures
import hashlib
import logging
import os
import threading
import time
from collections import deque

import nest_asyncio
import streamlit as st
from realitydefender import RealityDefender

import media_fetch

# The SDK is driven from a worker thread (see run_scan). nest_asyncio is
# retained because this app's history shows event-loop conflicts between
# Streamlit and the SDK; it is cheap and removing it is not worth the risk.
nest_asyncio.apply()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("deepfake_dtector")

SCAN_TIMEOUT_SECONDS = 180

# Scans charged to the operator's own key are rate limited, since the app is
# public and every scan costs them money. A visitor using their own key pays
# their own bill and is not subject to these.
SHARED_KEY_SCANS_PER_HOUR = int(os.getenv("SHARED_KEY_SCANS_PER_HOUR", "60"))
SHARED_KEY_SCANS_PER_SESSION_PER_HOUR = int(
    os.getenv("SHARED_KEY_SCANS_PER_SESSION_PER_HOUR", "5")
)

# Statuses the SDK reports for manipulated media. It rewrites "FAKE" to
# "MANIPULATED" before returning (realitydefender/detection/results.py), so
# matching on "FAKE" alone never fires; the others are listed for safety.
MANIPULATED_STATUSES = {"MANIPULATED", "SYNTHETIC", "FAKE"}
AUTHENTIC_STATUSES = {"AUTHENTIC", "REAL"}


def server_api_key():
    """The operator's key, from Streamlit secrets or the environment.

    Never rendered into the page: see the note in the sidebar below.
    """
    try:
        value = st.secrets.get("REALITY_DEFENDER_API_KEY")
    except Exception:
        # No secrets.toml at all (local runs) -- fall back to the environment.
        value = None
    return value or os.getenv("REALITY_DEFENDER_API_KEY") or ""


@st.cache_resource
def shared_key_usage():
    """Process-wide record of scans charged to the operator's key.

    Deliberately holds no credentials -- only timestamps -- so unlike a cached
    API client it is safe to share across every session in the process.
    """
    return {"lock": threading.Lock(), "events": deque()}


def claim_shared_key_slot(session_events):
    """Consume one shared-key scan allowance, or return a reason it was denied."""
    now = time.time()
    cutoff = now - 3600

    while session_events and session_events[0] < cutoff:
        session_events.popleft()
    if len(session_events) >= SHARED_KEY_SCANS_PER_SESSION_PER_HOUR:
        return "You have reached this session's hourly limit for the shared key."

    usage = shared_key_usage()
    with usage["lock"]:
        events = usage["events"]
        while events and events[0] < cutoff:
            events.popleft()
        if len(events) >= SHARED_KEY_SCANS_PER_HOUR:
            return "The shared key has reached its hourly limit. Try again later."
        events.append(now)

    session_events.append(now)
    return None


def run_scan(file_path, api_key):
    """Scan *file_path*, returning the SDK result or raising.

    The SDK runs in its own thread so its event loop cannot collide with the
    one Streamlit runs the script on.
    """

    def _scan():
        client = RealityDefender(api_key=api_key)
        return client.detect_file(file_path)

    # Not a `with` block: ThreadPoolExecutor.__exit__ joins the worker, so on
    # timeout it would block until the SDK returned anyway. Shutting down
    # without waiting lets the request thread go back to serving the page.
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        return executor.submit(_scan).result(timeout=SCAN_TIMEOUT_SECONDS)
    finally:
        executor.shutdown(wait=False)


def set_source(kind, path, token):
    """Record the media to scan, discarding whatever it replaces."""
    if st.session_state.get("source_path") != path:
        media_fetch.discard(st.session_state.get("source_path"))
    st.session_state.source_kind = kind
    st.session_state.source_path = path
    st.session_state.source_token = token
    if st.session_state.get("result_token") != token:
        st.session_state.result = None
        st.session_state.result_token = None


def clear_all():
    media_fetch.discard(st.session_state.get("source_path"))
    for key in (
        "source_kind", "source_path", "source_token",
        "result", "result_token", "last_url", "last_upload_token",
    ):
        st.session_state.pop(key, None)


# Sessions end without notice, so sweep anything an earlier one left behind.
media_fetch.purge_stale_temp_files()

st.session_state.setdefault("shared_key_events", deque())

col1, col2, col3 = st.columns([1, 2, 1])
with col2:
    st.title("🛡️ Deepfake Detector")
    st.caption("Powered by Reality Defender")

with st.sidebar:
    st.header("⚙️ Settings")

    # No value= here, deliberately. Streamlit serialises a widget's default
    # into the message it pushes over the WebSocket, so prefilling this with
    # the operator's key would hand that key to every visitor's browser --
    # type="password" only masks the characters on screen. The server key is
    # resolved below and never crosses the wire.
    api_key_input = st.text_input(
        "API Key",
        type="password",
        placeholder="Optional: use your own Reality Defender key",
        help="Leave blank to use this deployment's shared key, subject to rate limits.",
    )

    st.divider()
    st.info(
        """
        **How it works:**
        1. Upload a file or paste a URL.
        2. AI scans for manipulation traces.
        3. View the authenticity score.
        """
    )
    st.caption(
        "⚠️ Uploaded media is sent to Reality Defender, a third-party service, "
        "for analysis. Do not upload media you are not permitted to share."
    )

using_shared_key = not api_key_input
effective_api_key = api_key_input or server_api_key()

st.markdown("### 1. Choose Input Source")
tab1, tab2 = st.tabs(["📂 **File Upload**", "🔗 **URL Input**"])

with tab1:
    uploaded_file = st.file_uploader(
        "Drop an image or video here", type=["png", "jpg", "jpeg", "mp4", "mov", "avi"]
    )
    if uploaded_file is not None:
        payload = uploaded_file.getvalue()
        # Identify uploads by content, not by name: two different files called
        # "test.jpg" must not be treated as the same upload.
        token = f"upload:{hashlib.sha256(payload).hexdigest()}"
        # Both tabs re-run on every interaction, so claim the source only when
        # this is a genuinely new upload. Otherwise a file still held by the
        # uploader would clobber a URL fetched afterwards, and rewrite its own
        # temp file on every rerun.
        if st.session_state.get("last_upload_token") != token:
            suffix = os.path.splitext(uploaded_file.name)[1].lower()
            path = media_fetch.new_temp_path(suffix)
            with open(path, "wb") as handle:
                handle.write(payload)
            set_source("upload", path, token)
            st.session_state.last_upload_token = token

        st.success(f"Loaded: `{uploaded_file.name}`")
        with st.expander("Preview"):
            if uploaded_file.type and uploaded_file.type.startswith("image"):
                st.image(uploaded_file, use_container_width=True)
            else:
                st.video(uploaded_file)

with tab2:
    url_input = st.text_input("Paste Image or Video URL")
    if url_input and st.button("Fetch URL", type="secondary"):
        with st.status("Downloading media...", expanded=True) as status:
            try:
                path = media_fetch.fetch_to_temp(url_input)
            except media_fetch.UnsafeURLError as exc:
                # Safe to show: this text is about the URL the visitor typed.
                status.update(label=f"Download rejected: {exc}", state="error")
            except Exception:
                logger.exception("URL fetch failed")
                status.update(label="Download failed.", state="error")
            else:
                set_source("url", path, f"url:{url_input}")
                st.session_state.last_url = url_input
                status.update(label="Download complete!", state="complete", expanded=False)

    if st.session_state.get("source_kind") == "url":
        st.success(f"Ready to scan: `{st.session_state.get('last_url', '')}`")

st.markdown("---")

source_path = st.session_state.get("source_path")
if source_path:
    st.markdown("### 2. Analyze")
    if st.session_state.get("source_kind") == "url":
        st.caption(f"Scanning the fetched URL: `{st.session_state.get('last_url', '')}`")
    else:
        st.caption("Scanning the uploaded file.")
    if using_shared_key:
        st.caption(
            f"Using this deployment's shared key "
            f"({SHARED_KEY_SCANS_PER_SESSION_PER_HOUR} scans/hour per session). "
            "Enter your own key in the sidebar to lift this limit."
        )

    if st.button("🚀 Start Detection", type="primary", use_container_width=True):
        denial = None
        if not effective_api_key:
            denial = "No API key is configured. Enter one in the sidebar to scan."
        elif using_shared_key:
            denial = claim_shared_key_slot(st.session_state.shared_key_events)

        if denial:
            st.error(f"⚠️ {denial}")
        else:
            with st.status("Analyzing media...", expanded=True) as status:
                st.write("Uploading and scanning...")
                try:
                    result = run_scan(source_path, effective_api_key)
                except concurrent.futures.TimeoutError:
                    logger.warning("scan timed out after %ss", SCAN_TIMEOUT_SECONDS)
                    status.update(label="Analysis timed out. Try again.", state="error")
                except Exception:
                    # Detail goes to the logs; visitors get no internal detail.
                    logger.exception("scan failed")
                    status.update(label="Analysis failed.", state="error")
                else:
                    st.session_state.result = result
                    st.session_state.result_token = st.session_state.get("source_token")
                    logger.info(
                        "scan complete source=%s shared_key=%s status=%s",
                        st.session_state.get("source_kind"),
                        using_shared_key,
                        result.get("status"),
                    )
                    status.update(label="Analysis complete!", state="complete", expanded=False)

# Only ever show a result that belongs to the media currently selected.
if st.session_state.get("result") and st.session_state.get("result_token") == st.session_state.get("source_token"):
    result = st.session_state.result
    status_text = result.get("status") or "UNKNOWN"

    st.markdown("### 3. Results")
    container = st.container()
    if status_text in AUTHENTIC_STATUSES:
        container.success(f"## ✅ {status_text}")
    elif status_text in MANIPULATED_STATUSES:
        container.error(f"## 🚨 {status_text}")
    else:
        container.warning(f"## ⚠️ {status_text}")

    # score is Optional[float], already normalised to 0.0-1.0 by the SDK, and
    # None while a result is still processing.
    raw_score = result.get("score")
    score = None
    if isinstance(raw_score, (int, float)):
        score = min(max(float(raw_score), 0.0), 1.0)

    col_a, col_b = st.columns(2)
    with col_a:
        st.metric("Manipulation Score", f"{score:.2%}" if score is not None else "—")
        st.caption("0% = Real, 100% = Fake")
    with col_b:
        if score is not None:
            st.progress(score)
        else:
            st.caption("No score reported yet.")

    with st.expander("🔍 View Detailed Analysis"):
        st.json(result)

    if st.button("Start Over", type="secondary"):
        clear_all()
        st.rerun()
