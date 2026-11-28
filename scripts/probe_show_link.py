"""Does the Academic ID PDF carry a dilosi.services.gov.gr/show/<code> link?

    uv run python scripts/probe_show_link.py /path/to/file.pdf [/path/to/other.pdf]

PRIVACY: prints yes/no answers only. Never prints the link, the code, or any
other value from the document. Nothing is sent over the network.
"""
import re
import sys
from io import BytesIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pyhanko.pdf_utils.reader import PdfFileReader  # noqa: E402

from app import fields  # noqa: E402
from app.verify import extract_text  # noqa: E402

HOST = "dilosi.services.gov.gr"
SHOW_RE = re.compile(r"dilosi\.services\.gov\.gr/show/([A-Za-z0-9_-]+)")


def annotation_uris(data: bytes) -> list[str]:
    uris: list[str] = []
    try:
        reader = PdfFileReader(BytesIO(data))
    except Exception:
        return uris

    def walk(node, depth=0):
        if depth > 20:
            return
        try:
            kids = node.get("/Kids")
        except Exception:
            kids = None
        if kids:
            for k in kids:
                walk(k.get_object(), depth + 1)
            return
        try:
            annots = node.get("/Annots") or []
            for a in annots:
                a = a.get_object()
                action = a.get("/A")
                if action is not None:
                    uri = action.get_object().get("/URI")
                    if uri is not None:
                        uris.append(str(uri))
        except Exception:
            pass

    walk(reader.root["/Pages"])
    return uris


def codes(text: str) -> set[str]:
    return set(SHOW_RE.findall(text.replace("\n", "")))


def probe(path: str) -> dict:
    data = Path(path).read_bytes()
    layout, raw = extract_text(data, layout=True), extract_text(data, layout=False)
    annots = annotation_uris(data)
    c_layout, c_raw = codes(layout), codes(raw)
    c_annot = set().union(*(codes(u) for u in annots)) if annots else set()
    all_codes = c_layout | c_raw | c_annot
    doc_cell = fields.cell_after(layout, fields.DOC_CODE) or ""
    one = next(iter(all_codes), "")
    result = {
        "host_in_layout_text": HOST in layout.replace("\n", ""),
        "host_in_raw_text": HOST in raw.replace("\n", ""),
        "show_code_in_layout_text": bool(c_layout),
        "show_code_in_raw_text": bool(c_raw),
        "pdf_has_link_annotations": bool(annots),
        "show_code_in_link_annotation": bool(c_annot),
        "exactly_one_distinct_code": len(all_codes) == 1,
        "code_length_16_to_40": 16 <= len(one) <= 40,
        "code_equals_document_code_field": bool(one) and fields.norm(one) == doc_cell,
        "document_code_field_contains_code": bool(one) and fields.norm(one) in doc_cell,
    }
    del data, layout, raw
    return result, all_codes


paths = sys.argv[1:]
seen = []
for p in paths:
    res, cs = probe(p)
    seen.append(cs)
    print(Path(p).name)
    for k, v in res.items():
        print(f"  {k}={int(v)}")
if len(seen) == 2:
    print(f"codes_differ_between_files={int(seen[0] != seen[1])}")
