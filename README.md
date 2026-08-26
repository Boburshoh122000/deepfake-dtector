# Deepfake Detector

A Streamlit app and CLI that scan images and video for manipulation using the
[Reality Defender](https://www.realitydefender.com/) API.

## Setup

```bash
pip install -r requirements.txt
```

Provide an API key. There is no key embedded in this repository, and the app
fails closed without one.

**Local / CLI**

```bash
export REALITY_DEFENDER_API_KEY="your_key"
python detect.py path/to/media.jpg
python detect.py https://example.com/media.jpg
```

**Streamlit Cloud** — put the key in the app's *Secrets* panel:

```toml
REALITY_DEFENDER_API_KEY = "your_key"
```

Never commit it. `.streamlit/secrets.toml` is gitignored; `.streamlit/config.toml`
is not, because it carries the upload limit.

```bash
streamlit run app.py
```

## How keys are handled

The server-side key is resolved on the server and never sent to the browser.
A visitor may enter their own key in the sidebar, which takes precedence for
their session.

This matters more than it looks: Streamlit serialises a widget's `value=` into
the message it pushes over the WebSocket. Prefilling the API-key box with the
server key would deliver that key to every visitor, and `type="password"` only
masks the characters on screen. So the box starts empty, always.

Scans charged to the shared server key are rate limited, since anyone who can
reach the app can spend the operator's quota:

| Setting | Default | Meaning |
| --- | --- | --- |
| `SHARED_KEY_SCANS_PER_HOUR` | 60 | Ceiling across the whole deployment |
| `SHARED_KEY_SCANS_PER_SESSION_PER_HOUR` | 5 | Ceiling per visitor session |

These are a cost guardrail, **not** access control. A genuinely public
deployment should either require visitors to bring their own key or sit behind
authentication.

## URL input

`media_fetch.py` is the only path that fetches a user-supplied URL, shared by
both entry points so they cannot drift. It enforces:

- `http`/`https` only — the opener is built by hand, so urllib's default
  `file://`, `ftp://` and `data:` handlers are simply absent;
- a public-unicast destination, re-checked on every redirect hop, rejecting
  loopback, link-local (including cloud metadata at `169.254.169.254`),
  private and reserved ranges;
- a 20s timeout and a 25 MB cap, enforced mid-stream so a server that omits
  `Content-Length` cannot bypass it;
- a media content-type allowlist matching the upload tab's.

## Limits

- Uploads are capped at 25 MB (`.streamlit/config.toml`), matching the URL cap.
- Temp files live in one managed directory and are swept after 30 minutes, so
  sessions that end without warning do not accumulate media on a shared disk.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

`tests/test_media_fetch.py` covers the URL guards; `tests/test_app_smoke.py`
renders the app headless via `streamlit.testing`, including a regression test
that the server key never reaches the page.
