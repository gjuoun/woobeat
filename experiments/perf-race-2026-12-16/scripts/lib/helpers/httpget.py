#!/usr/bin/env python3
"""httpget.py - fetch one HTTP URL and write raw bytes to stdout.

Runs inside the perf container (python3 is installed by install_tools) so
pprof/stats capture does not depend on curl/wget being present in the image.
Usage: httpget.py <url> [timeout_seconds]
"""
import sys
import urllib.request


def main():
    if len(sys.argv) not in (2, 3):
        sys.stderr.write("usage: httpget.py <url> [timeout_seconds]\n")
        return 2
    url = sys.argv[1]
    timeout = float(sys.argv[2]) if len(sys.argv) == 3 else 10.0
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        sys.stdout.buffer.write(resp.read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
