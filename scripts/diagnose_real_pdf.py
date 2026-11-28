"""Structure-only diagnostics for the real PDF. Prints booleans and reason codes, never values.

    uv run python scripts/diagnose_real_pdf.py /path/to/file.pdf
"""
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import fields  # noqa: E402
from app.verify import extract_text, signature_times, verify_pdf  # noqa: E402

data = Path(sys.argv[1]).read_bytes()
t = signature_times(data)
skew = abs((t.signer - t.timestamp).total_seconds())
print(f"signer_vs_timestamp_skew_seconds={skew:.0f}")
now = max(t.signer, t.timestamp) + timedelta(minutes=1)
r = verify_pdf(data, now=now)
print(f"outcome_when_fresh={r.status}:{r.reason}")
for layout in (True, False):
    rep = fields.shape_report(extract_text(data, layout=layout))
    print(f"\nlayout={layout}")
    for lab, d in rep.items():
        flags = " ".join(f"{k}={int(v)}" for k, v in d.items())
        idx = fields.ALL_LABELS.index(lab) if lab in fields.ALL_LABELS else lab
        print(f"  {idx!s:>11} {flags}")
print("\nlayout map (row offset from role row, then column:class per cell;")
print(" L<n>=known label n, ROLE=ΠΡΟΠΤΥΧΙΑΚΟΣ, D<digits>=which of ΤΜΗΜΑ/ΜΗΧΑΝΙΚΩΝ/")
print(" ΗΛΕΚΤΡΟΝΙΚΩΝ/ΥΠΟΛΟΓΙΣΤΩΝ/ΠΛΗΡΟΦΟΡΙΚΗΣ (0-4) it holds, U=ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ)")
for row in fields.layout_map(extract_text(data, layout=True)):
    print("  " + row)
del data
