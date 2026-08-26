# Deepfake Detector

A Streamlit front end and CLI for [Reality Defender](https://www.realitydefender.com/)
deepfake detection. Submit an image or video — by upload or by URL — and get a
manipulation verdict and score.

## Setup

```bash
pip install -r requirements.txt
```

### Providing an API key

**No key is stored in this repository, and none should ever be committed.**

For the CLI, set the environment variable:

```bash
export REALITY_DEFENDER_API_KEY="your_key"
python detect.py path/to/media.jpg
python detect.py https://example.com/media.jpg
```

For the Streamlit app, either set the same environment variable, or — on
Streamlit Community Cloud — add it under **Settings → Secrets**:

```toml
REALITY_DEFENDER_API_KEY = "your_key"
```

Then:

```bash
streamlit run app.py
```

Visitors can also enter their own key in the sidebar, which takes precedence
over the server's key for that session.

## Deployment posture

Decide this before deploying publicly:

| Setting | Effect |
|---|---|
| `REQUIRE_VISITOR_KEY = "false"` (default) | The server's key is used when a visitor supplies none. Every scan is billed to you, subject to the rate limits below. |
| `REQUIRE_VISITOR_KEY = "true"` | The server's key is never used for visitor scans; each visitor must bring their own. **Recommended for any public, unauthenticated deployment.** |

When the server's key is in use, scans are limited to 10 per session per hour
and 200 per day across the whole app. These are a backstop against runaway
spend, not an access control — a public deployment that must not be abused
belongs behind authentication.

## Security

The app is built for the case where it is deployed publicly and anyone can
reach it:

- **The API key is never sent to the browser.** Widget defaults in Streamlit
  are serialized to every connected client, so the key is resolved server-side
  only and no credential is ever passed as a widget `value`.
- **URL fetching is restricted** (`safe_fetch.py`): `http`/`https` only,
  hostnames resolving to private, loopback, link-local, reserved or multicast
  addresses are refused, every redirect hop is re-validated, and downloads are
  capped in size and time. Non-HTTP schemes such as `file://`, `ftp://` and
  `data:` are unreachable because the opener is built without those handlers.
- **Temp files are tracked and deleted**, and files older than an hour left by
  a previous process are swept at session start.
- **Errors shown to users are generic**; details go to the log, so error text
  cannot be used to probe internal hosts.

Known residual risk: the private-address check resolves the hostname, but
urllib re-resolves when it connects, so DNS rebinding is not fully closed.
Deployments where that matters should enforce egress rules at the network
level.

Found a security issue? Please open an issue rather than a pull request.

## Tests

```bash
pip install pytest
python -m pytest
```

`test_safe_fetch.py` covers the URL guards, including local-file reads,
cloud-metadata and loopback SSRF, redirect bypasses, and the size cap.
