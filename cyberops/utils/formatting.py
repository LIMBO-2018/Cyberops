"""Terminal output formatting with optional Rich support."""
import sys
import json
from typing import Any, Dict, List, Optional

# Try to import Rich, but never fail if unavailable
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.syntax import Syntax
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


class Formatter:
    """Unified output formatter with automatic Rich fallback."""

    def __init__(self, use_rich: bool = True, json_mode: bool = False, quiet: bool = False):
        self.json_mode = json_mode
        self.quiet = quiet
        self.rich = None
        if use_rich and RICH_AVAILABLE and not json_mode:
            self.rich = Console(stderr=False)
            self.rich_err = Console(stderr=True)

    def print(self, message: str = "", style: Optional[str] = None, err: bool = False):
        """Print a message."""
        if self.json_mode:
            return
        if self.quiet and not err:
            return
        if self.rich and not err:
            self.rich.print(message, style=style)
        elif self.rich and err:
            self.rich_err.print(message, style=style or "red")
        else:
            stream = sys.stderr if err else sys.stdout
            stream.write(message + "\n")

    def print_json(self, data: Any):
        """Print JSON output."""
        print(json.dumps(data, indent=2, default=str))

    def print_table(self, title: str, columns: List[str], rows: List[List[Any]], 
                    column_styles: Optional[List[str]] = None):
        """Print a table."""
        if self.json_mode or self.quiet:
            return
        if self.rich:
            table = Table(title=title, box=box.ROUNDED)
            for i, col in enumerate(columns):
                style = column_styles[i] if column_styles and i < len(column_styles) else None
                table.add_column(col, style=style)
            for row in rows:
                table.add_row(*[str(c) for c in row])
            self.rich.print(table)
        else:
            # Plain text fallback
            self.print(f"\n=== {title} ===")
            col_widths = [max(len(str(c)), max((len(str(r[i])) for r in rows), default=0)) 
                          for i, c in enumerate(columns)]
            header = " | ".join(c.ljust(col_widths[i]) for i, c in enumerate(columns))
            self.print(header)
            self.print("-" * len(header))
            for row in rows:
                self.print(" | ".join(str(row[i]).ljust(col_widths[i]) 
                                      for i in range(len(columns))))

    def print_panel(self, title: str, content: str, style: Optional[str] = None):
        """Print content in a panel."""
        if self.json_mode or self.quiet:
            return
        if self.rich:
            self.rich.print(Panel(content, title=title, border_style=style or "blue"))
        else:
            self.print(f"\n{'='*50}")
            self.print(f"  {title}")
            self.print(f"{'='*50}")
            self.print(content)

    def print_success(self, message: str):
        self.print(f"[✓] {message}", style="green" if self.rich else None)

    def print_error(self, message: str):
        self.print(f"[✗] {message}", style="red" if self.rich else None, err=True)

    def print_warning(self, message: str):
        self.print(f"[!] {message}", style="yellow" if self.rich else None)

    def print_info(self, message: str):
        self.print(f"[ℹ] {message}", style="cyan" if self.rich else None)

    def progress(self, description: str = "Working..."):
        """Return a progress context manager if Rich is available."""
        if self.rich:
            return Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.rich,
                transient=True,
            )
        # Dummy progress for fallback
        return DummyProgress(self, description)


class DummyProgress:
    """Fallback progress indicator when Rich is unavailable."""
    def __init__(self, formatter: Formatter, description: str):
        self.formatter = formatter
        self.description = description

    def __enter__(self):
        if not self.formatter.quiet and not self.formatter.json_mode:
            self.formatter.print(f"{self.description}...")
        return self

    def __exit__(self, *args):
        return False

    def add_task(self, description: str, total: Optional[int] = None):
        return 0

    def update(self, task_id: int, advance: int = 1, description: Optional[str] = None):
        pass
