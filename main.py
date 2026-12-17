"""Entry point: python main.py --keyfile KEYFILE --vault VAULT COMMAND"""
import sys

if sys.version_info < (3, 12):
    sys.exit("Error: Python 3.12 or higher is required.")

from passmgr.bootstrap import build_container
from passmgr.cli.app import run_cli
from passmgr.common.log import configure
from passmgr.platform.hardening import disable_core_dumps

if __name__ == "__main__":
    configure()
    if not disable_core_dumps().effective:
        print("Warning: unable to disable core dumps on this system.", file=sys.stderr)
    sys.exit(run_cli(sys.argv[1:], build_container()))