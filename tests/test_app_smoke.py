"""End-to-end render tests for the Streamlit app.

AppTest executes app.py the way the server does, so these catch removed
kwargs, bad state handling and import errors that a syntax check cannot.
"""

import os

import pytest
from streamlit.testing.v1 import AppTest

APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py")


def run_app(**env):
    for key, value in env.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    app = AppTest.from_file(APP, default_timeout=30)
    app.run()
    return app


def test_app_renders_without_a_key():
    app = run_app(REALITY_DEFENDER_API_KEY=None)
    assert not app.exception, [e.value for e in app.exception]
    assert "Deepfake Detector" in app.title[0].value


def test_app_renders_with_a_server_key():
    app = run_app(REALITY_DEFENDER_API_KEY="rd_test_key_not_real")
    assert not app.exception, [e.value for e in app.exception]


def test_server_key_is_never_sent_to_the_browser():
    """The regression test for the credential leak.

    The API key widget must not carry the server key as its value; that value
    is what Streamlit serialises and pushes to every visitor.
    """
    secret = "rd_test_server_side_only_abc123"
    app = run_app(REALITY_DEFENDER_API_KEY=secret)

    key_inputs = [w for w in app.text_input if w.label == "API Key"]
    assert len(key_inputs) == 1
    assert key_inputs[0].value != secret
    assert not key_inputs[0].value

    # And it must not reach the page through any other rendered element.
    rendered = " ".join(str(element.value) for element in app.markdown)
    rendered += " ".join(str(element.value) for element in app.caption)
    assert secret not in rendered


def test_scan_button_hidden_until_media_is_selected():
    app = run_app(REALITY_DEFENDER_API_KEY="rd_test_key_not_real")
    labels = [b.label for b in app.button]
    assert not any("Start Detection" in label for label in labels)


def test_url_fetch_rejects_local_file_scheme():
    """A visitor typing file:// must get a rejection, not a file read."""
    app = run_app(REALITY_DEFENDER_API_KEY="rd_test_key_not_real")

    url_boxes = [w for w in app.text_input if w.label == "Paste Image or Video URL"]
    assert len(url_boxes) == 1
    url_boxes[0].set_value("file:///etc/passwd").run()

    fetch = [b for b in app.button if b.label == "Fetch URL"]
    assert len(fetch) == 1
    fetch[0].click().run()

    assert not app.exception, [e.value for e in app.exception]
    # No media may have been selected as a result.
    assert "source_path" not in app.session_state

    # And the rejection must name the scheme rather than silently no-op.
    assert any("scheme" in str(e.label).lower() for e in app.status), [
        str(e.label) for e in app.status
    ]
