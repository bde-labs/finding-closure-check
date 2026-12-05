"""Run the CLI: python3 -B -m finding_closure_check."""
import sys

from .cli import main


def main_cli() -> None:
    raise SystemExit(main(sys.argv[1:]))


if __name__ == "__main__":
    main_cli()
