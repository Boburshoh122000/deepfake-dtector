"""Command-line deepfake detection for a local file or an http(s) URL."""

import argparse
import json
import os
import sys

from realitydefender import RealityDefender

import safe_fetch
from safe_fetch import FetchError


def main():
    parser = argparse.ArgumentParser(
        description="Detect deepfakes in images and videos (local files or URLs)."
    )
    parser.add_argument("path", help="Path to a local file, or an http(s) URL.")
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=safe_fetch.DEFAULT_MAX_BYTES,
        help="Maximum download size for URLs (default: %(default)s).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=safe_fetch.DEFAULT_TIMEOUT,
        help="Download timeout in seconds (default: %(default)s).",
    )
    args = parser.parse_args()

    # No fallback literal: a missing key must fail loudly rather than silently
    # spending someone else's quota.
    api_key = os.environ.get("REALITY_DEFENDER_API_KEY")
    if not api_key:
        print(
            "Error: set REALITY_DEFENDER_API_KEY in your environment.",
            file=sys.stderr,
        )
        sys.exit(2)

    temp_file = None
    try:
        if safe_fetch.is_url(args.path):
            print(f"Downloading {args.path}...")
            temp_file = safe_fetch.download_media(
                args.path, max_bytes=args.max_bytes, timeout=args.timeout
            )
            file_to_scan = temp_file
        else:
            file_to_scan = args.path
            if not os.path.isfile(file_to_scan):
                print(f"Error: file not found: {file_to_scan}", file=sys.stderr)
                sys.exit(1)

        print(f"Scanning file: {file_to_scan}...")
        result = RealityDefender(api_key=api_key).detect_file(file_to_scan)
        print(json.dumps(result, indent=2, default=str))

    except FetchError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"An error occurred: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        if temp_file and os.path.exists(temp_file):
            os.remove(temp_file)
            print("Cleaned up temporary file.")


if __name__ == "__main__":
    main()
