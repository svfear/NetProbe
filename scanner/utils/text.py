"""Text that came from the network is data, never markup.

A banner, a TLS subject or an HTTP ``Server:`` header is whatever the scanned
host decided to send. Everything that reaches a terminal, an HTML report or a
spreadsheet goes through these helpers first, so a hostile service cannot
inject markup, terminal escapes or spreadsheet formulas into a report.
"""
import html
import re

MAX_REMOTE_CHARS = 200

# C0 and C1 control characters, except the whitespace we normalise below.
_CONTROL_CHARS = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]')
_WHITESPACE = re.compile(r'\s+')

# Excel, LibreOffice and Sheets treat a leading =, +, - or @ as a formula.
_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')


def strip_control_chars(value: str) -> str:
    """Remove escape sequences and other control characters from a string."""
    return _CONTROL_CHARS.sub('', value)


def clean_remote_text(value, limit: int = MAX_REMOTE_CHARS):
    """Flatten remote text to one printable line, or None.

    Control characters are removed, whitespace is collapsed, and the result is
    truncated, so a banner cannot move the cursor, retitle the terminal, or
    grow a report without bound.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    cleaned = strip_control_chars(value)
    cleaned = _WHITESPACE.sub(' ', cleaned).strip()
    if limit and len(cleaned) > limit:
        cleaned = cleaned[:max(limit - 3, 0)] + '...'
    return cleaned


def html_escape(value, limit: int = MAX_REMOTE_CHARS) -> str:
    """Escape a value for HTML text or an attribute value."""
    return html.escape(clean_remote_text(value, limit) or '', quote=True)


def csv_cell(value) -> str:
    """Return a spreadsheet-safe cell.

    The csv module handles quoting; what it cannot do is stop a spreadsheet
    from evaluating a cell that starts with =, +, - or @. Prefixing an
    apostrophe makes the cell text without changing what a reader sees.
    """
    cleaned = clean_remote_text(value)
    if not cleaned:
        return ''
    if cleaned.startswith(_FORMULA_PREFIXES):
        return "'" + cleaned
    return cleaned
