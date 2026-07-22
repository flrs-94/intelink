"""Output helpers – coloured terminal output and JSON export.

All modules should use these helpers instead of ``print()`` directly so that
the output format stays consistent and JSON mode works everywhere.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Sequence

from rich.console import Console
from rich.table import Table
from rich import box

_console = Console(highlight=False)
_err_console = Console(stderr=True, highlight=False)


# ── Plain text helpers ────────────────────────────────────────────────────────


def print_info(message: str) -> None:
    """Print an informational line (cyan)."""
    _console.print(f"[cyan]ℹ[/cyan]  {message}")


def print_success(message: str) -> None:
    """Print a success line (green)."""
    _console.print(f"[green]✔[/green]  {message}")


def print_warning(message: str) -> None:
    """Print a warning line (yellow)."""
    _console.print(f"[yellow]⚠[/yellow]  {message}")


def print_error(message: str) -> None:
    """Print an error line (red) to stderr."""
    _err_console.print(f"[red]✖[/red]  {message}")


def print_section(title: str) -> None:
    """Print a section header."""
    _console.rule(f"[bold blue]{title}[/bold blue]")


# ── Table helper ──────────────────────────────────────────────────────────────


def print_table(
    title: str,
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
) -> None:
    """Render *rows* as a Rich table with *columns* headers.

    Parameters
    ----------
    title:
        Table caption shown above the table.
    columns:
        Column header names.
    rows:
        Iterable of row tuples (must match *columns* length).
    """
    table = Table(title=title, box=box.ROUNDED, show_lines=True)
    for col in columns:
        table.add_column(col, style="dim")
    for row in rows:
        table.add_row(*[str(v) for v in row])
    _console.print(table)


# ── JSON export ───────────────────────────────────────────────────────────────


def print_json(data: Any, indent: int = 2) -> None:
    """Dump *data* as pretty-printed JSON to stdout."""
    _console.print_json(json.dumps(data, default=str, indent=indent))


def to_json(data: Any, indent: int = 2) -> str:
    """Serialise *data* to a JSON string."""
    return json.dumps(data, default=str, indent=indent)
