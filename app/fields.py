"""Parse required student verification fields from Academic ID text.

The text comes from pdftotext and is only ever produced for a PDF whose digital
signature has already passed verification. Nothing in here may print or log
extracted field values.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date

from . import config

# --- Greek Label Constants (normalised: uppercase, no accents) ---
ROLE = "ΙΔΙΟΤΗΤΑ ΔΙΚΑΙΟΥΧΟΥ"
INSTITUTION = "ΤΜΗΜΑ/ΙΝΣΤΙΤΟΥΤΟ ΚΑΙ ΙΔΡΥΜΑ/ΦΟΡΕΑΣ"
AM = "ΑΡΙΘΜΟΣ ΜΗΤΡΩΟΥ"
DOC_CODE = "ΚΩΔΙΚΟΣ ΨΗΦΙΑΚΟΥ ΕΓΓΡΑΦΟΥ"
EXPIRY = "ΗΜΕΡΟΜΗΝΙΑ ΛΗΞΗΣ ΔΕΕ"

OTHER_LABELS = (
    "ΚΩΔΙΚΟΣ ΑΚΑΔΗΜΑΙΚΗΣ ΤΑΥΤΟΤΗΤΑΣ",
    "ΕΔΡΑ ΤΜΗΜΑΤΟΣ/ΙΝΣΤΙΤΟΥΤΟΥ",
    "ΤΟΠΟΣ ΜΟΝΙΜΗΣ ΚΑΤΟΙΚΙΑΣ",
    "ΦΟΙΤΗΤΗΣ ERASMUS",
    "ΕΤΟΣ ΕΙΣΑΓΩΓΗΣ",
)
ALL_LABELS = (ROLE, INSTITUTION, AM, DOC_CODE, EXPIRY) + OTHER_LABELS

REQUIRED_LABELS = (
    (ROLE, "role"),
    (INSTITUTION, "institution"),
    (AM, "am"),
    (DOC_CODE, "doc_code"),
    (EXPIRY, "expiry"),
)

# --- Table Layout Geometry Constants ---
MAX_ROW_WRAP = 3          # max wrapped lines above or below a vertically-centred label
LABEL_COL_SLACK = 2       # column tolerance when checking if text starts in the label column
VALUE_COL_LEFT_SLACK = 2  # left column tolerance for aligned lines in a value cell
VALUE_COL_RIGHT_SLACK = 6 # right column tolerance for aligned lines in a value cell

# --- Field Value Patterns ---
_CELL_RE = re.compile(r"\S+(?: \S+)*")  # words separated by single spaces (2+ spaces split columns)
_DATE_RE = re.compile(r"\b(\d{1,2})[./-](\d{1,2})[./-](\d{4})\b")
_AM_RE = re.compile(r"\b(\d{4,10})\b")
_CODE_RE = re.compile(r"\b([A-Z0-9][A-Z0-9-]{5,63})\b")
_YEAR_RE = re.compile(r"\b(19|20)\d{2}\b")


def _fold(s: str) -> str:
    """Upper-case and strip Greek accents while preserving horizontal spacing."""
    decomposed = unicodedata.normalize("NFD", s)
    stripped = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
    return stripped.upper().replace("\u00a0", " ")


def norm(s: str) -> str:
    """Upper-case, strip Greek accents, and collapse whitespace to single spaces."""
    return re.sub(r"\s+", " ", _fold(s)).strip()


def _compile_label_re(label: str) -> re.Pattern[str]:
    """Match a known label, tolerating spaces around '/' and line wraps."""
    parts = [re.escape(p) for p in re.split(r"\s+", label.replace("/", " / "))]
    return re.compile(r"\s*".join(parts))


_LABEL_RES = {lab: _compile_label_re(lab) for lab in ALL_LABELS}


# --- Low-Level Cell & Line Helpers ---

def _cells(line: str) -> list[tuple[int, str]]:
    """Return (start_column, text) for each cell on a line (columns split on 2+ spaces)."""
    return [(m.start(), m.group()) for m in _CELL_RE.finditer(line)]


def _starts_with_known_label(text: str) -> bool:
    return any(rx.match(text) for rx in _LABEL_RES.values())


def _find_label_line(lines: list[str], label: str) -> tuple[int, re.Match[str]] | None:
    rx = _LABEL_RES[label]
    for i, line in enumerate(lines):
        m = rx.search(line)
        if m:
            return i, m
    return None


# --- Extraction Strategies ---

def segments(text: str) -> dict[str, str]:
    """Map each known label to the flat text between it and the next known label."""
    flat = norm(text)
    hits: list[tuple[int, int, str]] = []
    for lab, rx in _LABEL_RES.items():
        m = rx.search(flat)
        if m:
            hits.append((m.start(), m.end(), lab))
    hits.sort()

    out: dict[str, str] = {}
    for i, (_, end, lab) in enumerate(hits):
        stop = hits[i + 1][0] if i + 1 < len(hits) else len(flat)
        out[lab] = flat[end:stop].strip(" :\t")
    return out


def cell_after(text: str, label: str) -> str | None:
    """Return the single-line table cell immediately following `label`.

    In `-layout` output, the cell is on the same line (stopping before the next
    column's 2+ space gap). In reading-order output where the label stands alone
    on its line, the cell is the first column of the next non-empty line.
    """
    lines = [_fold(line) for line in text.splitlines()]
    hit = _find_label_line(lines, label)
    if hit is None:
        return None
    line_idx, match = hit

    rest = lines[line_idx][match.end():].strip(" :\t")
    if not rest:
        rest = next((l.strip() for l in lines[line_idx + 1:] if l.strip()), "")
    return norm(re.split(r"\s{2,}", rest)[0])


def _find_row_band(lines: list[str], label_idx: int, label_col: int) -> range:
    """Find the vertical line range [top..bottom] of a multi-line table row.

    On the real Academic ID, a row's label is vertically centred in the left column
    while the value column to its right wraps onto lines above and below it.
    A line belongs to this row's band if it is non-blank and has no text in the
    label column.
    """
    def has_text_in_label_col(line: str) -> bool:
        cs = _cells(line)
        return bool(cs) and cs[0][0] <= label_col + LABEL_COL_SLACK

    top = label_idx
    while (
        top - 1 >= 0
        and label_idx - top < MAX_ROW_WRAP
        and lines[top - 1].strip()
        and not has_text_in_label_col(lines[top - 1])
    ):
        top -= 1

    bottom = label_idx
    while (
        bottom + 1 < len(lines)
        and bottom - label_idx < MAX_ROW_WRAP
        and lines[bottom + 1].strip()
        and not has_text_in_label_col(lines[bottom + 1])
    ):
        bottom += 1

    return range(top, bottom + 1)


def _extract_table_column(
    lines: list[str], band: range, label_idx: int, label_end: int
) -> list[str]:
    """Extract the aligned value column immediately to the right of the label across `band`."""
    row_cells: list[list[tuple[int, str]]] = []
    for j in band:
        if j == label_idx:
            cs = [
                (m.start(), m.group().lstrip(": "))
                for m in _CELL_RE.finditer(lines[j], label_end)
            ]
            cs = [(col, txt) for col, txt in cs if txt]
        else:
            cs = _cells(lines[j])
        row_cells.append(cs)

    candidate_cols = [col for cs in row_cells for col, _ in cs]
    if not candidate_cols:
        return []

    val_col = min(candidate_cols)
    min_col = val_col - VALUE_COL_LEFT_SLACK
    max_col = val_col + VALUE_COL_RIGHT_SLACK

    parts: list[str] = []
    for cs in row_cells:
        aligned = [
            txt
            for col, txt in cs
            if min_col <= col <= max_col and not _starts_with_known_label(txt)
        ]
        if aligned:
            parts.append(aligned[0])
    return parts


def _extract_stacked_lines(lines: list[str], start_idx: int) -> list[str]:
    """Extract vertically stacked value lines (reading-order output) up to the next label."""
    parts: list[str] = []
    for line in lines[start_idx:]:
        cs = _cells(line)
        if not cs:
            if parts:
                break
            continue
        first_cell = cs[0][1]
        if _starts_with_known_label(first_cell):
            break
        parts.append(first_cell)
    return parts


def cell_block_after(text: str, label: str) -> str | None:
    """Return the complete multi-line value cell for `label`.

    Handles both 2D `-layout` output (where wrapped lines sit in an aligned column
    above/below the label) and 1D reading-order output (where wrapped lines sit
    directly below the label).
    """
    lines = [_fold(line) for line in text.splitlines()]
    hit = _find_label_line(lines, label)
    if hit is None:
        return None
    line_idx, match = hit

    band = _find_row_band(lines, line_idx, match.start())
    parts = _extract_table_column(lines, band, line_idx, match.end())
    if not parts:
        parts = _extract_stacked_lines(lines, line_idx + 1)
    elif len(band) == 1:
        # Reading-order edge case: first line follows the label on the same line,
        # and wrapped lines continue at column 0 on subsequent lines.
        parts.extend(_extract_stacked_lines(lines, line_idx + 1))
    return norm(" ".join(parts))


# --- Parsed Document Fields ---

@dataclass(frozen=True)
class Fields:
    role_ok: bool
    institution_ok: bool
    # Extracted document values are excluded from repr() to prevent PII leaks in logs/tracebacks.
    expiry: date | None = field(default=None, repr=False)
    am: str | None = field(default=None, repr=False)
    doc_code: str | None = field(default=None, repr=False)
    admission_year: int | None = field(default=None, repr=False)


class FieldError(Exception):
    """Raised with a short reason code (never with document field contents)."""


def _parse_date(text: str) -> date | None:
    m = _DATE_RE.search(text)
    if not m:
        return None
    try:
        return date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
    except ValueError:
        return None


def parse(text: str, raw_text: str | None = None) -> Fields:
    """Parse and validate fields from both `-layout` (`text`) and plain (`raw_text`) views.

    Both role and institution checks must hold in both views so a quirk of one
    text-extraction mode cannot cause a false acceptance.
    """
    raw_text = text if raw_text is None else raw_text
    seg = segments(text)
    for lab, code in REQUIRED_LABELS:
        if not seg.get(lab):
            raise FieldError(f"field_missing_{code}")

    role_ok = (
        cell_after(text, ROLE) == config.REQUIRED_ROLE
        and cell_after(raw_text, ROLE) == config.REQUIRED_ROLE
    )

    inst_layout = cell_block_after(text, INSTITUTION) or ""
    inst_raw = cell_block_after(raw_text, INSTITUTION) or ""
    institution_ok = all(
        norm(part) in inst_layout and norm(part) in inst_raw
        for part in config.REQUIRED_INSTITUTION_PARTS
    )

    expiry = _parse_date(seg[EXPIRY])
    am_match = _AM_RE.search(seg[AM])
    code_match = _CODE_RE.search(seg[DOC_CODE])
    year_match = _YEAR_RE.search(seg.get("ΕΤΟΣ ΕΙΣΑΓΩΓΗΣ", ""))

    return Fields(
        role_ok=role_ok,
        institution_ok=institution_ok,
        expiry=expiry,
        am=am_match.group(1) if am_match else None,
        doc_code=code_match.group(1) if code_match else None,
        admission_year=int(year_match.group(0)) if year_match else None,
    )


# --- Privacy-Safe Structure Diagnostics (booleans & column classes only) ---

_DEPT_WORDS = ("ΤΜΗΜΑ", "ΜΗΧΑΝΙΚΩΝ", "ΗΛΕΚΤΡΟΝΙΚΩΝ", "ΥΠΟΛΟΓΙΣΤΩΝ", "ΠΛΗΡΟΦΟΡΙΚΗΣ")


def _cell_class(cell: str) -> str:
    """Classify a cell without revealing its text (used by scripts/diagnose_real_pdf.py)."""
    for k, lab in enumerate(ALL_LABELS):
        if _LABEL_RES[lab].match(cell):
            return f"L{k}"
    n = norm(cell)
    if n == config.REQUIRED_ROLE:
        return "ROLE"
    tags = "".join(str(k) for k, w in enumerate(_DEPT_WORDS) if w in n.split())
    if norm(config.REQUIRED_UNIVERSITY) in n:
        tags += "U"
    return f"D{tags}" if tags else "OTHER"


def layout_map(text: str) -> list[str]:
    """Return column:class tokens per line from the role row to the Έδρα row."""
    lines = [_fold(line) for line in text.splitlines()]
    start = _find_label_line(lines, ROLE)
    end = _find_label_line(lines, "ΕΔΡΑ ΤΜΗΜΑΤΟΣ/ΙΝΣΤΙΤΟΥΤΟΥ")
    if not start:
        return ["role row not found"]
    lo = max(0, start[0] - 2)
    hi = end[0] if end and end[0] > start[0] else start[0] + 6
    out = []
    for j in range(lo, min(hi + 1, len(lines))):
        cells = " ".join(f"{c}:{_cell_class(t)}" for c, t in _cells(lines[j]))
        out.append(f"{j - start[0]:+d} {cells or '(blank)'}")
    return out


def shape_report(text: str) -> dict[str, dict[str, bool]]:
    """Return structure-only boolean flags for debugging the parser on a real PDF."""
    seg = segments(text)
    rep: dict[str, dict[str, bool]] = {}
    for lab in ALL_LABELS:
        v = seg.get(lab)
        rep[lab] = {
            "label_found": lab in seg,
            "value_nonempty": bool(v),
            "has_date": bool(v and _DATE_RE.search(v)),
            "has_number": bool(v and _AM_RE.search(v)),
        }

    required = config.REQUIRED_ROLE
    seg_role = seg.get(ROLE, "")
    rep["role_checks"] = {
        "cell_exact": cell_after(text, ROLE) == required,
        "segment_exact": seg_role == required,
        "segment_starts_with": seg_role.split()[:1] == [required],
    }

    lines = [_fold(line) for line in text.splitlines()]
    role_hit = _find_label_line(lines, ROLE)
    inst_hit = _find_label_line(lines, INSTITUTION)
    block = cell_block_after(text, INSTITUTION) or ""
    first_cell = cell_after(text, INSTITUTION) or ""
    seg_inst = seg.get(INSTITUTION, "")
    uni = norm(config.REQUIRED_UNIVERSITY)
    dept = norm(config.REQUIRED_DEPARTMENT)

    rep["institution_checks"] = {
        "row_below_role": bool(role_hit and inst_hit and 0 < inst_hit[0] - role_hit[0] <= 2),
        "block_university": uni in block,
        "block_department": dept in block,
        "block_word_informatics": "ΠΛΗΡΟΦΟΡΙΚΗΣ" in block,
        "block_multiline": block != first_cell,
        "block_starts_above_label": bool(block) and not block.startswith(first_cell or "\0"),
        "segment_university": uni in seg_inst,
        "segment_department": dept in seg_inst,
    }
    return rep
