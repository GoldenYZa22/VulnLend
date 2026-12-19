import argparse
import ipaddress
import sys
from pathlib import Path

from .app import make_server


def main() -> int:
    parser = argparse.ArgumentParser(prog="vulnlend", description="Run the deliberately vulnerable VulnLend training app.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1", help="Address to bind (default 127.0.0.1, this computer only)")
    parser.add_argument("--data-dir", default="vulnlend_data", help="Where the database and uploads are kept (reset on every start)")
    parser.add_argument("--i-understand-this-is-insecure", action="store_true",
                        help="Required to bind to anything other than localhost. Do not do this on a shared network.")
    args = parser.parse_args()

    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host == "localhost"
    if not loopback and not args.i_understand_this_is_insecure:
        print("Refusing to expose a deliberately vulnerable app beyond this computer.", file=sys.stderr)
        return 2

    server = make_server(args.host, args.port, Path(args.data_dir))
    print(f"\nVulnLend running at http://{args.host}:{args.port}  (Ctrl+C to stop)")
    print("Deliberately insecure. Fictional data only. Test only this local copy.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
