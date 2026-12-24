"""Launch the localhost-only web UI after securing its listening socket."""

import argparse
import errno
import secrets
import socket
import sys
import threading
import webbrowser

from werkzeug.serving import ThreadedWSGIServer

from ot_recon.webapp.api import create_app

HOST = "127.0.0.1"
DEFAULT_PORT = 8765


class LocalServer(ThreadedWSGIServer):
    # Windows SO_REUSEADDR can share a live listener's port.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, app, port):
        self.automatic = port is None
        super().__init__(HOST, DEFAULT_PORT if self.automatic else port, app)

    def server_bind(self):
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            super().server_bind()
        except OSError as exc:
            # Windows can return WSAEACCES for an exclusively held port.
            if not self.automatic or (exc.errno != errno.EADDRINUSE
                                      and getattr(exc, "winerror", None) not in (10013, 10048)):
                raise
            self.server_address = (HOST, 0)
            super().server_bind()


def _open_browser(url):
    try:
        if webbrowser.open(url):
            return
    except (OSError, webbrowser.Error):
        pass
    print("[!] Open the link above manually in your browser.", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ot-recon-web",
        description="OT-Recon local web UI (listens on 127.0.0.1 only)",
    )
    parser.add_argument("--port", type=int,
                        help="Require a specific port (0 selects a free port). Default: prefer 8765.")
    parser.add_argument("--no-browser", action="store_true",
                        help="Do not open the browser automatically")
    args = parser.parse_args(argv)
    if args.port is not None and not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")

    token = secrets.token_urlsafe(24)
    with LocalServer(create_app(token), args.port) as server:
        port = server.server_address[1]
        if args.port is None and port != DEFAULT_PORT:
            print(f"[!] Port {DEFAULT_PORT} is unavailable. Starting a separate session on {port}.")
            print("    An earlier session may still be running. Check before repeating jobs.")
        url = f"http://{HOST}:{port}/?token={token}"
        print(f"[+] OT-Recon web UI: {url}")
        print("    Localhost only. Keep this window open. Press Ctrl+C to stop.", flush=True)
        if not args.no_browser:
            threading.Thread(target=_open_browser, args=(url,), daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    main()
