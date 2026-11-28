import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

# Fake document text in the shape pdftotext produces. All values are invented.
FAKE_TEXT = """
                         ΑΚΑΔΗΜΑΪΚΗ ΤΑΥΤΟΤΗΤΑ
Κωδικός ψηφιακού εγγράφου            ABCD1234EFGH5678
Κωδικός ακαδημαϊκής ταυτότητας       000000000000
Ιδιότητα Δικαιούχου                  ΠΡΟΠΤΥΧΙΑΚΟΣ
Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας   ΤΜΗΜΑ ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ
                                     ΠΛΗΡΟΦΟΡΙΚΗΣ - ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ
Έδρα Τμήματος/Ινστιτούτου            ΠΑΤΡΑ
Αριθμός Μητρώου                      1099999
Τόπος μόνιμης κατοικίας              ΚΑΠΟΥ
Φοιτητής Erasmus                     ΟΧΙ
Έτος Εισαγωγής                       2023
Ημερομηνία Λήξης ΔΕΕ                 31/08/2099
"""
