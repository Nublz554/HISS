#!/usr/bin/env python3
"""One entry point for the HISS live tracker. Re-render, and optionally serve it on loopback.

    python scripts/refresh_tracker.py              # render once
    python scripts/refresh_tracker.py --open       # render, then print the file:// path
    python scripts/refresh_tracker.py --serve      # render, then serve on 127.0.0.1:8787
    python scripts/refresh_tracker.py --serve --port 9000

Why a loopback server rather than a --watch loop: a watch loop re-renders on a timer whether
or not anybody is looking, and it cannot say what it last served. A server re-renders on every
request, so what a browser shows after a refresh is BY CONSTRUCTION a render of the current
store. The staleness line on the index reports that property after the fact; this makes it
true rather than reported.

Bound to 127.0.0.1 explicitly and never 0.0.0.0. These pages carry engagement material --
target hostnames, request excerpts -- and the data home exists precisely because that material
must not leave the machine. Nothing here makes an outbound call.

Read-only with respect to the claim store: rendering writes only inside the dashboard
directory, which is regenerated wholesale.
"""
from __future__ import annotations

import argparse
import functools
import http.server
import socketserver
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import findings_model as FM  # noqa: E402
import build_dashboard as BD  # noqa: E402


def build() -> dict:
    """Render once and report, including anything the tracker could not attribute."""
    result = BD.render()
    print(f"claims rendered : {result['claims']}")
    print(f"tally           : {result['tally']}")
    print(f"files written   : {len(result['written'])}")
    print(f"freshness       : {'STALE - the store is newer than this render' if result['stale'] else 'FRESH'}")
    print(f"stores          : {result['evidence_files']} evidence file(s), "
          f"{result['report_files']} report file(s), "
          f"{len(result['unclaimed'])} not referenced by any claim")
    for rel in result["unclaimed"]:
        print(f"  unattributed  : {rel}")
    print(f"index           : {Path(result['out_dir']) / 'index.html'}")
    return result


class _Rerender(http.server.SimpleHTTPRequestHandler):
    """Serves the dashboard, re-rendering from the stores before every GET."""

    def do_GET(self):                                     # noqa: N802 (stdlib naming)
        BD.render()
        return super().do_GET()

    def log_message(self, fmt, *args):
        sys.stderr.write("  served %s\n" % (self.path,))


def serve(port: int) -> int:
    out_dir = FM.dashboard_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    handler = functools.partial(_Rerender, directory=str(out_dir))
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", port), handler) as httpd:
        print(f"serving {out_dir}")
        print(f"  http://127.0.0.1:{port}/   (loopback only; Ctrl-C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nstopped")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Refresh (and optionally serve) the HISS tracker.")
    ap.add_argument("--serve", action="store_true",
                    help="serve on loopback, re-rendering on every request")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--open", action="store_true", help="print the file:// path after rendering")
    args = ap.parse_args()

    result = build()
    if args.open:
        print(f"\nfile:///{str(Path(result['out_dir']) / 'index.html').replace(chr(92), '/')}")
    if args.serve:
        return serve(args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
