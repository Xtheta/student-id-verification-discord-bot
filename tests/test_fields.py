from datetime import date

import pytest

from app import config, fields
from conftest import FAKE_TEXT


def test_parse_fake_layout_text():
    f = fields.parse(FAKE_TEXT)
    assert f.role_ok and f.institution_ok
    assert f.expiry == date(2099, 8, 31)
    assert f.am == "1099999"
    assert f.doc_code == "ABCD1234EFGH5678"
    assert f.admission_year == 2023


def test_parse_non_layout_text_label_then_value_on_next_line():
    text = "\n".join(l.strip() for l in FAKE_TEXT.replace("   ", "\n").splitlines() if l.strip())
    f = fields.parse(text)
    assert f.role_ok and f.institution_ok and f.am == "1099999"


def test_accents_and_case_do_not_matter():
    f = fields.parse(FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "Προπτυχιακός"))
    assert f.role_ok


@pytest.mark.parametrize("role", ["ΜΕΤΑΠΤΥΧΙΑΚΟΣ", "ΑΠΟΦΟΙΤΟΣ", "ΑΛΛΟ"])
def test_other_roles_are_not_allowed(role):
    assert not fields.parse(FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", role)).role_ok


def test_other_department_fails_institution():
    t = FAKE_TEXT.replace("ΠΛΗΡΟΦΟΡΙΚΗΣ", "ΦΥΣΙΚΗΣ")
    assert not fields.parse(t).institution_ok


def test_other_university_fails_institution():
    t = FAKE_TEXT.replace("ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ", "ΠΑΝΕΠΙΣΤΗΜΙΟ ΙΩΑΝΝΙΝΩΝ")
    assert not fields.parse(t).institution_ok


def test_patras_in_another_field_does_not_count():
    # The university name must be inside the institution field, not e.g. the address.
    t = FAKE_TEXT.replace("ΠΛΗΡΟΦΟΡΙΚΗΣ - ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ", "ΠΛΗΡΟΦΟΡΙΚΗΣ - ΠΑΝΕΠΙΣΤΗΜΙΟ ΑΘΗΝΩΝ")
    t = t.replace("ΚΑΠΟΥ", "ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ")
    assert not fields.parse(t).institution_ok


@pytest.mark.parametrize("label,code", [
    ("Ιδιότητα Δικαιούχου", "field_missing_role"),
    ("Αριθμός Μητρώου", "field_missing_am"),
    ("Ημερομηνία Λήξης ΔΕΕ", "field_missing_expiry"),
])
def test_missing_label_raises_reason_code(label, code):
    with pytest.raises(fields.FieldError) as e:
        fields.parse(FAKE_TEXT.replace(label, "Κάτι άλλο"))
    assert str(e.value) == code


def test_shape_report_contains_booleans_only():
    rep = fields.shape_report(FAKE_TEXT)
    for lab, d in rep.items():
        assert all(isinstance(v, bool) for v in d.values())
    assert rep[fields.AM]["has_number"]


@pytest.mark.parametrize("value", ["ΠΡΟΠΤΥΧΙΑΚΟΣ ΑΠΟΦΟΙΤΟΣ", "ΠΡΟΠΤΥΧΙΑΚΟΣ (ΑΝΑΣΤΟΛΗ)", "ΠΡΟΠΤΥΧΙΑΚΟΣ ΜΕΤΑΠΤΥΧΙΑΚΟΣ"])
def test_role_must_match_exactly(value):
    assert not fields.parse(FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", value)).role_ok


def test_role_cell_ignores_text_in_the_next_column():
    # What the real document needed: something else follows the role on the same
    # line or in the next block, so "everything up to the next known label" is
    # more than the role. The cell rule takes only the role's own column.
    t = FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "ΠΡΟΠΤΥΧΙΑΚΟΣ        Ονοματεπώνυμο   ΚΑΠΟΙΟΣ ΚΑΠΟΙΟΣ")
    assert fields.parse(t).role_ok
    assert not fields.shape_report(t)["role_checks"]["segment_exact"]


def test_role_cell_on_next_line_when_label_stands_alone():
    t = FAKE_TEXT.replace("Ιδιότητα Δικαιούχου                  ΠΡΟΠΤΥΧΙΑΚΟΣ",
                          "Ιδιότητα Δικαιούχου\nΠΡΟΠΤΥΧΙΑΚΟΣ\nΟνοματεπώνυμο\nΚΑΠΟΙΟΣ")
    assert fields.parse(t).role_ok


def test_role_cell_single_space_qualifier_still_rejected():
    t = FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "ΠΡΟΠΤΥΧΙΑΚΟΣ ΑΠΟΦΟΙΤΟΣ        ΑΛΛΟ")
    assert not fields.parse(t).role_ok


def test_institution_cell_wraps_onto_next_line():
    f = fields.parse(FAKE_TEXT)
    assert f.institution_ok
    assert fields.shape_report(FAKE_TEXT)["institution_checks"]["block_multiline"]


def test_institution_text_in_another_column_does_not_count():
    # The real cell says ΦΥΣΙΚΗΣ; the CEID name only appears in a column to the right.
    t = FAKE_TEXT.replace(
        "ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ",
        "ΤΜΗΜΑ ΦΥΣΙΚΗΣ                                    "
        "ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ ΠΛΗΡΟΦΟΡΙΚΗΣ")
    assert not fields.parse(t).institution_ok


def test_institution_needs_full_department_name():
    t = FAKE_TEXT.replace("ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ", "ΤΜΗΜΑ")
    assert not fields.parse(t).institution_ok


def test_institution_stops_at_the_next_row():
    # University name only in the next row (Έδρα), not in the institution cell.
    t = FAKE_TEXT.replace("ΠΛΗΡΟΦΟΡΙΚΗΣ - ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ", "ΠΛΗΡΟΦΟΡΙΚΗΣ")
    t = t.replace("ΠΑΤΡΑ\n", "ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ\n")
    assert not fields.parse(t).institution_ok


def test_institution_stacked_layout():
    t = ("Ιδιότητα Δικαιούχου\nΠΡΟΠΤΥΧΙΑΚΟΣ\n"
         "Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας\n"
         "ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ ΠΛΗΡΟΦΟΡΙΚΗΣ\n"
         "ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ\n"
         "Έδρα Τμήματος/Ινστιτούτου\nΠΑΤΡΑ\n")
    assert fields.cell_block_after(t, fields.INSTITUTION).endswith("ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ")


def test_institution_inline_start_with_stacked_continuation():
    t = ("Ιδιότητα Δικαιούχου: ΠΡΟΠΤΥΧΙΑΚΟΣ\n"
         "Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας: ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ\n"
         "ΠΛΗΡΟΦΟΡΙΚΗΣ - ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ\n"
         "Έδρα Τμήματος/Ινστιτούτου: ΠΑΤΡΑ\n")
    block = fields.cell_block_after(t, fields.INSTITUTION)
    assert "ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ ΠΛΗΡΟΦΟΡΙΚΗΣ" in block
    assert "ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ" in block
    assert "ΠΑΤΡΑ" not in block.replace("ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ", "")


CENTRED = """
Ιδιότητα Δικαιούχου                  ΠΡΟΠΤΥΧΙΑΚΟΣ            ΚΑΤΙ ΑΛΛΟ
                                     ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ
Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας   ΠΛΗΡΟΦΟΡΙΚΗΣ, ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ
Έδρα Τμήματος/Ινστιτούτου            ΠΑΤΡΑ
"""


def test_institution_value_starting_above_a_centred_label():
    block = fields.cell_block_after(CENTRED, fields.INSTITUTION)
    assert block == ("ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ "
                     "ΠΛΗΡΟΦΟΡΙΚΗΣ, ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ")
    assert fields.shape_report(CENTRED)["institution_checks"]["block_starts_above_label"]


def test_line_above_does_not_reach_into_the_role_row():
    block = fields.cell_block_after(CENTRED, fields.INSTITUTION)
    assert "ΠΡΟΠΤΥΧΙΑΚΟΣ" not in block and "ΚΑΤΙ" not in block


def test_text_above_in_another_column_is_ignored():
    t = CENTRED.replace(
        "                                     ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ",
        "                                                       "
        "ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ")
    assert fields.cell_block_after(t, fields.INSTITUTION) == "ΠΛΗΡΟΦΟΡΙΚΗΣ, ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ"


def test_full_department_name_needed_in_reading_order():
    layout = FAKE_TEXT
    raw = FAKE_TEXT.replace("ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ", "ΤΜΗΜΑ")
    assert not fields.parse(layout, raw).institution_ok


# Same shape as the real document's layout map: label alone on its line, value
# lines above and below it in the value column, another column further right.
REAL_SHAPE = """
        Ονοματεπώνυμο                           ΚΑΠΟΙΟΣ
        Ιδιότητα Δικαιούχου                     ΠΡΟΠΤΥΧΙΑΚΟΣ
                                                ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ
        Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας
                                                ΠΛΗΡΟΦΟΡΙΚΗΣ, ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ
        Έδρα Τμήματος/Ινστιτούτου               ΠΑΤΡΑ
"""


def test_real_shape_label_centred_between_value_lines():
    block = fields.cell_block_after(REAL_SHAPE, fields.INSTITUTION)
    assert block == ("ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ "
                     "ΠΛΗΡΟΦΟΡΙΚΗΣ, ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ")
    assert fields.cell_after(REAL_SHAPE, fields.ROLE) == "ΠΡΟΠΤΥΧΙΑΚΟΣ"


def test_real_shape_other_department_rejected():
    t = REAL_SHAPE.replace("ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ", "ΦΥΣΙΚΗΣ,")
    t = t.replace("ΠΛΗΡΟΦΟΡΙΚΗΣ, ", "")
    assert "ΠΛΗΡΟΦΟΡΙΚΗΣ" not in fields.cell_block_after(t, fields.INSTITUTION)


def test_real_shape_band_stops_at_role_and_next_rows():
    block = fields.cell_block_after(REAL_SHAPE, fields.INSTITUTION)
    assert "ΠΡΟΠΤΥΧΙΑΚΟΣ" not in block and "ΠΑΤΡΑ " not in block + " "


def test_layout_row_must_show_university_and_informatics():
    # Reading order looks right, but the institution row in the layout view does not.
    layout = FAKE_TEXT.replace("ΠΛΗΡΟΦΟΡΙΚΗΣ - ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ", "ΦΥΣΙΚΗΣ")
    layout = layout.replace("ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ", "")
    assert not fields.parse(layout, FAKE_TEXT).institution_ok


def test_layout_missing_half_the_name_goes_to_review():
    layout = FAKE_TEXT.replace("ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ", "ΚΑΙ")
    assert not fields.parse(layout, FAKE_TEXT).institution_ok


def test_role_must_hold_in_both_views():
    raw = FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "ΜΕΤΑΠΤΥΧΙΑΚΟΣ")
    assert not fields.parse(FAKE_TEXT, raw).role_ok


def test_layout_map_shows_structure_only():
    rows = fields.layout_map(FAKE_TEXT)
    joined = " ".join(rows)
    assert "ROLE" in joined and "L1" in joined and "D" in joined
    assert "1099999" not in joined and "ABCD" not in joined and "ΚΑΠΟΥ" not in joined


@pytest.fixture
def eligibility(monkeypatch):
    """Let a test change who is accepted; the defaults come back afterwards."""
    for name in ("ALLOWED_ROLES", "REQUIRED_UNIVERSITY", "REQUIRED_DEPARTMENT",
                 "REQUIRED_INSTITUTION_PARTS"):
        monkeypatch.setattr(config, name, getattr(config, name))
    return config.set_eligibility


def test_several_roles_can_be_allowed(eligibility):
    eligibility(roles="Προπτυχιακός, Μεταπτυχιακός")
    assert fields.parse(FAKE_TEXT).role_ok
    assert fields.parse(FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "ΜΕΤΑΠΤΥΧΙΑΚΟΣ")).role_ok
    assert not fields.parse(FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "ΑΠΟΦΟΙΤΟΣ")).role_ok


def test_other_university_and_department(eligibility):
    t = (FAKE_TEXT.replace("ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ", "ΦΥΣΙΚΗΣ")
         .replace("ΠΛΗΡΟΦΟΡΙΚΗΣ - ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ", "- ΠΑΝΕΠΙΣΤΗΜΙΟ ΙΩΑΝΝΙΝΩΝ"))
    assert not fields.parse(t).institution_ok
    eligibility(university="Πανεπιστήμιο Ιωαννίνων", department="Φυσικής")
    assert fields.parse(t).institution_ok
    assert not fields.parse(FAKE_TEXT).institution_ok


def test_empty_department_accepts_whole_university(eligibility):
    t = FAKE_TEXT.replace("ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ", "ΦΥΣΙΚΗΣ").replace(
        "ΠΛΗΡΟΦΟΡΙΚΗΣ - ", "- ")
    assert not fields.parse(t).institution_ok
    eligibility(department="")
    assert fields.parse(t).institution_ok


def test_unset_values_keep_defaults_and_bad_values_refused(eligibility):
    eligibility(None, None, None)
    assert config.ALLOWED_ROLES == ("ΠΡΟΠΤΥΧΙΑΚΟΣ",)
    with pytest.raises(ValueError):
        eligibility(roles=" , ")
    with pytest.raises(ValueError):
        eligibility(university="  ")
