# Security & Code Audit — deepfake-dtector

**Scope:** `app.py` (195 lines), `detect.py` (77), `requirements.txt`, `.gitignore` — the entire repository at `c28f57f`.
**Date:** 2026-08-24
**Method:** 7 parallel dimension audits (secrets, SSRF, filesystem, concurrency, correctness, dependencies, abuse/cost), each finding put through an adversarial refutation pass, then a completeness critic. 80 candidate findings → 3 refuted → 77 retained and deduplicated to the 31 distinct issues below. Every mechanism marked *proven* was reproduced in this container.

**Threat model.** The Streamlit app is deployed to Streamlit Community Cloud as a public, unauthenticated web app. All visitors share one process, one filesystem, one Python interpreter. The operator's API key pays for every scan. The GitHub repo is currently **private** — this limits, but does not remove, the credential exposure, because the deployed app hands the key out on its own (C2).

---

## Severity summary

| Sev | Count | Issues |
|---|---|---|
| Critical | 2 | Live API key in source; key served to every visitor's browser |
| High | 5 | SSRF; arbitrary-scheme local file read; unmetered billing; cross-session client cache; guaranteed crash on current Streamlit |
| Medium | 13 | Temp-file leak, missing size/time limits, stale-state bugs, unpinned runtime, no privacy notice, no audit trail |
| Low / Info | 11 | Error-message oracles, dead code, missing README/LICENSE/tests/CI |

---

## Critical

### C1 — Live Reality Defender API key hardcoded in source
`app.py:14`, `detect.py:11`

```python
DEFAULT_API_KEY = os.getenv("REALITY_DEFENDER_API_KEY", "rd_695514645a00b6d0_…")
```

The key is the `os.getenv` **default**, so it is what runs whenever the environment variable is unset — which is the normal case. The `rd_<16hex>_<32hex>` shape is a real issued key, not a placeholder, and the comment above it ("or hardcoded (for demo purposes)") confirms it was pasted deliberately. The identical literal appears in both files, so a fix applied only to `app.py` leaves a live copy behind.

It is present in **all 7 commits**, from the initial commit (2025-12-05) onward, and has been pushed to `origin`. It therefore exists in every tree object on GitHub's servers, in every clone, and in GitHub's dangling-object store — which survives a force-pushed history rewrite.

**Consequence:** editing the line does not remediate. **Only rotation does.**

**Fix, in order:**
1. **Revoke and reissue the key in the Reality Defender console now.** Treat it as burned. Every step below is worthless until this is done.
2. Replace both literals with a fail-closed lookup:
   - `app.py`: `DEFAULT_API_KEY = st.secrets.get("REALITY_DEFENDER_API_KEY") or os.getenv("REALITY_DEFENDER_API_KEY")`, then `st.stop()` with an operator-facing message if falsy.
   - `detect.py`: `api_key = os.environ["REALITY_DEFENDER_API_KEY"]` so a missing key raises rather than silently falling back.
3. Put the new key in the Streamlit Cloud **Secrets** panel, never in the repo.
4. Optionally scrub history (`git filter-repo --replace-text`), force-push, have collaborators re-clone, and ask GitHub Support to GC dangling objects. This is cleanup, not containment.
5. Enable GitHub secret scanning + push protection so the next paste is blocked at push time.

### C2 — The key is transmitted to every visitor's browser; `type="password"` is cosmetic
`app.py:25`

```python
api_key_input = st.text_input("API Key", value=DEFAULT_API_KEY, type="password")
```

`type="password"` only sets the rendered HTML input type. `value=` is a **server-to-client payload**: Streamlit serializes widget defaults into the ForwardMsg protobuf pushed over the app's WebSocket, and the front end assigns it to the input's `value`. The operator's key is therefore delivered in cleartext to every anonymous visitor at first paint — the sidebar is open by default on Streamlit Cloud.

Extraction needs no exploit: `document.querySelector('input[type=password]').value` in the console, flipping the element's `type` to `text` in DevTools, selecting the field contents and copy-pasting, or reading the raw WebSocket frame.

**This is what makes C1 critical rather than merely bad.** The private repo protects the key from casual discovery; the deployed app then hands it out anyway. Repo visibility offers zero protection here.

**Fix:** never prefill the widget with the server-side secret. Drop `value=` entirely and resolve the effective key server-side:
```python
api_key_input = st.text_input("API Key", type="password",
                              placeholder="Optional: use your own Reality Defender key")
effective_key = api_key_input or DEFAULT_API_KEY   # server-side only
```
Then pass `effective_key` — never `DEFAULT_API_KEY` — to the call sites at lines 150/152.

---

## High

### H1 — Server-side request forgery via the URL tab
`app.py:60` (`detect.py:32`) — **proven**

`download_file()` passes a user-supplied string straight to `urllib.request.urlopen` with no validation of scheme, host, or address. `is_url()` is **defined at `app.py:40` and never called** (verified: the only occurrence in `app.py` is the definition itself; `detect.py:51` does call it). The URL tab at line 127 invokes `download_file(url_input)` directly.

A visitor can make the server issue arbitrary requests to cloud metadata endpoints, `localhost`, and private ranges. Redirects are followed by default, so even a future scheme/host check on the initial URL would be bypassed by a 302.

Exfiltration is **blind** — fetched content is uploaded to Reality Defender and only the detection verdict is rendered, never the bytes. But `st.error(f"Failed to download URL: {e}")` (line 69) is a reliable success/failure oracle for probing internal hosts and ports.

**Fix:** allowlist `http`/`https` before fetching; resolve the hostname and reject loopback/link-local/private/reserved addresses; disable redirect following (or re-validate every hop) with a custom `HTTPRedirectHandler`; set a timeout and a byte cap (H1 pairs with M2/M3).

### H2 — Arbitrary local file read and non-HTTP schemes
`app.py:60` — **proven**

Because `is_url()` is never called, the default `urllib` opener is reachable with any scheme it supports. Verified in this container:

```
handlers: DataHandler, FTPHandler, FileHandler, HTTPHandler, HTTPSHandler, ...
urlopen(Request('file:///tmp/_victim.txt')) -> 'SECRET-LOCAL-FILE-CONTENTS'
```

So `file:///proc/self/environ`, `file:///app/.streamlit/secrets.toml`, or any readable path is fetched by the server, written to a temp file, and uploaded to a third-party SaaS under the operator's account. `ftp://` and `data:` are likewise reachable.

The read is blind for the same reason as H1, and the same error oracle applies — but the file contents genuinely leave the machine.

**Fix:** the scheme allowlist in H1 closes this. Actually calling `is_url()` is necessary but **not sufficient**, since it only checks a string prefix.

### H3 — Unauthenticated, unmetered spend of the operator's API key
`app.py:144-152`

No authentication, no rate limiting, no quota, no CAPTCHA anywhere in the app. Every visitor's scan is billed to the operator. Combined with C2 (visitors can simply take the key and use it directly, off-app), the operator's Reality Defender quota, spend, rate limits, and abuse reputation are all fully controlled by anonymous strangers. This is a financial DoS with no ceiling.

**Fix:** require the visitor to supply their own key (drop the server-side default from the UI path entirely), or put the app behind auth and add per-session rate limiting plus a global daily cap.

### H4 — `@st.cache_resource` shares one API client across all sessions
`app.py:36-38`

```python
@st.cache_resource
def get_client(api_key):
    return RealityDefender(api_key=api_key)
```

`st.cache_resource` is a **process-wide, cross-session** cache, not per-user. Every distinct key string a visitor types becomes a permanent entry in a global dict that is never evicted or bounded — an unauthenticated visitor can grow it without limit, and every visitor-supplied key is retained in server memory for the process lifetime.

The cached client also carries whatever event loop / connection state it was built with across `nest_asyncio` and the `ThreadPoolExecutor` at lines 81-83, so a client constructed on one thread's loop is reused from another.

**Fix:** don't cache a credential-bearing client globally. Construct it per scan, or key the cache on a session id and bound its size.

### H5 — `st.image(use_column_width=…)` crashes on current Streamlit
`app.py:120` — **proven**

```python
st.image(uploaded_file, use_column_width=True) if uploaded_file.type.startswith('image') else st.video(uploaded_file)
```

`use_column_width` was removed from `st.image`. Verified against Streamlit 1.62.0:

```
TypeError: ImageMixin.image() got an unexpected keyword argument 'use_column_width'
```

Because `requirements.txt` pins `streamlit` **unpinned** (M8), the next container rebuild pulls current Streamlit and the image preview raises for every image upload. The replacement kwarg is `use_container_width`.

**Fix:** `st.image(uploaded_file, use_container_width=True)`, and pin `streamlit` (M8).

---

## Medium

| # | Issue | Location | Detail |
|---|---|---|---|
| M1 | **Temp files are never deleted** | `app.py` (all paths) | `app.py` has no `os.remove`, no `finally`, no cleanup of any kind — verified by grep. `detect.py` does clean up (`finally:` at line 70). Every upload and every URL fetch leaves a file on the shared Streamlit Cloud disk forever: unbounded disk growth, and other users' media retained indefinitely. |
| M2 | **No download size cap** | `app.py:60-66`, `detect.py:33` | The read loop has no byte limit; `detect.py` is worse (`response.read()` reads the whole body into memory at once). A single URL to a large file fills the disk or exhausts RAM. |
| M3 | **No timeout on `urlopen`** | `app.py:60`, `detect.py:32` | No `timeout=`. A slow-loris or hanging endpoint pins the request thread indefinitely. |
| M4 | **No timeout on `future.result()`** | `app.py:83` | Blocks forever if the SDK call hangs; the worker thread and the Streamlit session are stuck. |
| M5 | **URL input bypasses the file-type allowlist** | `app.py:103` vs `127` | Uploads are restricted to `png/jpg/jpeg/mp4/mov/avi`; the URL path enforces nothing, and line 49 actively relabels extension-less content as `.jpg`. |
| M6 | **Stale results shown for the wrong file** | `app.py:162` | `st.session_state.scan_result` persists across reruns. Choose a new file and the previous file's verdict is still rendered, with no indication it is stale — a correctness bug with real consequences for a tool whose entire output is a trust verdict. |
| M7 | **URL tab silently overrides the upload tab** | `app.py:117` vs `136` | Both tabs assign `file_to_scan`; the URL branch runs later and wins. A user with a file loaded in tab 1 and a URL in tab 2 scans the URL while the UI shows both as ready. |
| M8 | **Stale temp reused when filenames match** | `app.py:106` | The guard compares `uploaded_file.name` only. Uploading a different file with the same name re-scans the **old** cached temp file. |
| M9 | **`streamlit` and `requests` unpinned** | `requirements.txt` | Directly causes H5. Builds are not reproducible; the git log shows five commits fighting Python/aiohttp version drift — evidence this has already bitten. |
| M10 | **`realitydefender==0.1.6` pinned to a stale 0.x patch** | `requirements.txt` | A pre-1.0 exact pin never receives upstream security or upload-guard fixes. |
| M11 | **No privacy notice** | `app.py` (UI) | Users upload faces and personal media that are transmitted to a third-party SaaS and retained on a shared disk (M1). Nothing in the UI discloses this. For biometric/face data this carries real GDPR/BIPA exposure. |
| M12 | **No logging or audit trail** | both files | Nothing is logged. A public app spending the operator's money has zero basis for abuse investigation, attribution, or incident response. |
| M13 | **Crash on a missing/None score** | `app.py:184` | `f"{score:.2%}"` raises `TypeError` if the SDK returns `None`; `result.get('score', 0.0)` only defends against an absent key, not a null value. `st.progress(score)` at line 187 additionally assumes a 0.0–1.0 domain that the `.2%` formatting contradicts. |

---

## Low / Informational

- **Error text rendered to anonymous users** — `app.py:69, 86`: `st.error(f"…{e}")` exposes internal paths, hostnames, and stack detail; also the SSRF/LFI oracle noted in H1/H2.
- **Raw upstream response dumped to the page** — `app.py:190`: `st.json(result)` publishes the full third-party response, including any account or request metadata it carries.
- **Operator's local path published** — `detect.py:45`: hardcoded `/Users/bobur/.gemini/antigravity/brain/…` discloses the author's username and local directory layout, and is a broken default for every other user.
- **Attacker-influenced temp filenames** — `app.py:107`: `suffix=f"_{uploaded_file.name}"` puts a user-controlled string into the temp path.
- **Orphaned temp file on download failure** — `app.py:52`: `mkstemp` creates the file before the fetch; if the fetch raises, the empty file is left behind.
- **`is_url()` is dead code in `app.py`** — line 40, never called (root cause of H1/H2).
- **Forged User-Agent on attacker-supplied fetches** — `app.py:58`: the server impersonates Chrome-on-macOS when fetching arbitrary URLs, defeating third parties' own abuse controls.
- **`Start Over` resets only 2 of 6 session-state keys** — `app.py:192-195`: leaves `uploaded_temp_path`, `last_uploaded_name`, `url_temp_path`, `last_url` behind, so "start over" doesn't.
- **Dead code** — unused `color` variable (lines 174/177/180, never read); unused `client` at line 150 duplicating the `get_client` call at 152; unused `temp_file_path` at line 100; `import concurrent.futures` at line 72 mid-file; `requests` in `requirements.txt` is never imported; `nest_asyncio.apply()` at line 10 is vestigial once the SDK runs in its own thread.
- **`.gitignore` ignores `.streamlit/`** — blocks committing `config.toml` (where the upload size cap belongs) along with `secrets.toml`. Ignore `.streamlit/secrets.toml` specifically.
- **`download_file`/`is_url` duplicated and already diverged** — the two copies differ three ways (suffix fallback, chunked vs whole-body read, `is_url` actually being called). Every URL fix must be made twice.
- **No README, LICENSE, tests, CI, SECURITY.md, or `.github/` at all** — and no `runtime.txt`/`.python-version` despite a git history of Python-version fights.

---

## Refuted during verification

Three candidate findings were rejected rather than reported, and are listed so they aren't re-raised:

1. **"The preview breaks because the upload buffer is never rewound."** The premise is true — `app.py:109-113` drains `uploaded_file` and nothing calls `seek(0)`. The conclusion is wrong: `UploadedFile` subclasses `io.BytesIO`, and both `st.image` and `st.video` call `data.seek(0)` then `getvalue()` internally, which returns the whole buffer regardless of position. The preview renders correctly.
2. **"DNS rebinding / TOCTOU on the URL check."** There is no time-of-check to race — the host is never inspected at all (H1). This is guidance for the *fix*, not a defect in the current code.
3. **"`st.button(use_container_width=…)` at line 144 is the same removed kwarg as H5."** Raised by the completeness critic; **false positive**. Verified against Streamlit 1.62.0: `use_container_width` is still a valid `st.button` parameter and the call is accepted. Only `st.image`'s `use_column_width` (H5) actually raises.

---

## Recommended order of work

1. **Rotate the API key.** Nothing else matters until this is done — the key is in 7 commits on GitHub and is handed to every visitor of the deployed app.
2. Remove `value=DEFAULT_API_KEY` from the sidebar widget (C2) and both hardcoded literals (C1).
3. Decide the app's posture: if it stays public, visitors must bring their own key (H3). If it's yours alone, put it behind auth.
4. Close the URL path: scheme allowlist, private-IP rejection, no redirects, timeout, size cap (H1, H2, M2, M3).
5. Add temp-file cleanup with `try/finally` (M1).
6. Pin `streamlit` and fix `use_column_width` → `use_container_width` (H5, M9).
7. The rest as capacity allows.
