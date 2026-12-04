"""Report renderers. terminal.py renders a ScanResult to the console with
rich; html.py renders it to a standalone, shareable HTML report. Both take
a pqc_scanner.models.ScanResult and import nothing else from this package."""
from . import terminal, html  # noqa: F401
