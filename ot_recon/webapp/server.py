# ot_recon/webapp/server.py
#
# Entry point for `ot-recon-web`: starts the localhost-only web UI.
# Binds to 127.0.0.1 only. A random token is required for every page and
# API call; the browser is opened at a URL that carries it once.

import argparse
import secrets
import threading
import webbrowser

from ot_recon.webapp.api import create_app

HOST = "127.0.0.1"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ot-recon-web",
        description="OT-Recon local web UI (listens on 127.0.0.1 only)",
    )
    parser.add_argument("--port", type=int, default=8765,
                        help="Port on 127.0.0.1 (default: 8765)")
    parser.add_argument("--no-browser", action="store_true",
                        help="Do not open the browser automatically")
    args = parser.parse_args(argv)

    token = secrets.token_urlsafe(24)
    app = create_app(token)
    url = f"http://{HOST}:{args.port}/?token={token}"

    print(f"[+] OT-Recon web UI: {url}")
    print("    Localhost only. Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    app.run(host=HOST, port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
