"""Command-line deepfake detection for local files and URLs."""

import argparse
import logging
import os
import sys

from realitydefender import RealityDefender

import media_fetch

logger = logging.getLogger("deepfake_dtector.cli")


def main():
    parser = argparse.ArgumentParser(
        description="Detect deepfakes in images and videos (local files or URLs)."
    )
    parser.add_argument("path", help="Path to a local file, or a URL to media.")
    parser.add_argument(
        "--verbose", action="store_true", help="Log what is happening while it runs."
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(message)s",
    )

    # Fail closed: no embedded fallback key. An unset variable is an error, not
    # a silent switch to somebody else's credential.
    api_key = os.getenv("REALITY_DEFENDER_API_KEY")
    if not api_key:
        print(
            "Error: REALITY_DEFENDER_API_KEY is not set.\n"
            '  export REALITY_DEFENDER_API_KEY="your_key"',
            file=sys.stderr,
        )
        return 2

    temp_file = None
    try:
        if media_fetch.is_url(args.path):
            print(f"Downloading {args.path}...")
            try:
                temp_file = media_fetch.fetch_to_temp(args.path)
            except media_fetch.UnsafeURLError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
            file_to_scan = temp_file
        else:
            file_to_scan = args.path

        if not os.path.exists(file_to_scan):
            print(f"Error: File not found: {file_to_scan}", file=sys.stderr)
            return 1

        print(f"Scanning file: {file_to_scan}...")
        client = RealityDefender(api_key=api_key)
        result = client.detect_file(file_to_scan)
        print(result)
        return 0

    except Exception as exc:
        print(f"An error occurred: {exc}", file=sys.stderr)
        logger.exception("scan failed")
        return 1
    finally:
        media_fetch.discard(temp_file)
        if temp_file:
            print("Cleaned up temporary file.")


if __name__ == "__main__":
    sys.exit(main())
