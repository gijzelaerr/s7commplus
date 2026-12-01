"""``s7commplus time``: read or set the PLC's clock."""

from __future__ import annotations

import argparse
import datetime

from ._common import EXIT_OK, Subparsers, add_command, add_connection_options, open_client


def _new_time(text: str) -> datetime.datetime:
    """Parse ``--set``: ``now``, or an ISO 8601 time with its UTC offset."""
    if text == "now":
        return datetime.datetime.now(datetime.timezone.utc)
    try:
        value = datetime.datetime.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an ISO 8601 time: {text!r}") from None
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError(f"give the UTC offset, e.g. {text}+00:00: the PLC keeps its clock in UTC")
    return value


def register(subparsers: Subparsers) -> None:
    """Add the ``time`` command."""
    parser = add_command(subparsers, "time", "read the PLC's clock, or set it with --set")
    add_connection_options(parser)
    parser.add_argument(
        "--set",
        dest="new_time",
        type=_new_time,
        metavar="TIME",
        help="set the clock: 'now' (this computer's clock) or an ISO 8601 time with a UTC offset, e.g. 2026-12-01T12:00:00+01:00",
    )
    parser.set_defaults(handler=run)


def run(args: argparse.Namespace) -> int:
    """Print the PLC time in UTC, after setting it if ``--set`` is given."""
    with open_client(args) as client:
        if args.new_time is not None:
            client.set_plc_time(args.new_time)
        print(client.get_plc_time().isoformat())
    return EXIT_OK
