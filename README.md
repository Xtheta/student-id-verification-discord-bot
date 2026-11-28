# Student ID verification Discord bot

One slash command, `/verify <pdf>`, that checks a Gov.gr Wallet Academic ID PDF
and gives a student role in your Discord server.

It works for **any Greek university and department**, and for undergraduate
(ΠΡΟΠΤΥΧΙΑΚΟΣ) or postgraduate (ΜΕΤΑΠΤΥΧΙΑΚΟΣ) students, or both. Every Academic
ID in Gov.gr Wallet is sealed by the same Ministry, so only the three settings
in [Use it for your university](#use-it-for-your-university) change. Out of the
box it is set up for undergraduates of the Department of Computer Engineering
and Informatics (CEID), University of Patras.

**Never commit a real Academic ID PDF** (or any text extracted from one). It holds
the student's name, student number, address and photo. `.gitignore` and
`.dockerignore` exclude `*.pdf`, `*.txt`, `.env*` (except `.env.example`) and
every database file.

```
bot.py            Discord wiring + /verify handler
app/config.py     pinned roots (SHA-256), signer identity, time windows, field rules
app/verify.py     signature + timestamp + freshness checks, then field checks
app/fields.py     parses the few fields we need from pdftotext output
app/store.py      SQLite of HMAC(AM) + year; in-memory one-time replay keys
scripts/manage_db.py  database admin: init, stats, purge old years, check/unregister a student
certs/            HARICA Qualified RSA Root CA 2021, APED Global Root CA (+ APED TSA CA)
tests/            unit, throwaway-PKI signature, bot handler, opt-in real-PDF tests
PRIVACY.md        note for users (post it in the server rules)
LLM_POLICY.md     how LLM tools were used, and the rules for contributors who use them
```

## Decision rules

| Outcome | When |
|---|---|
| **rejected** | not a PDF, > 1 MB, no / broken / multiple signatures, signature does not cover the whole file, chain does not reach the pinned HARICA root through the pinned eSeal CA, signer is not `VATEL-997001671` / `Ministry of Digital Governance`, signer or timestamp certificate revoked, no timestamp or timestamp not reaching the pinned APED root through the pinned APED TSA CA, signing time or timestamp older than the freshness window (default 1 hour, `MAX_AGE_MINUTES`) or in the future, the two more than 2 min apart, the exact same file already used (replay key = SHA-256 of the signature) |
| **review** (mod channel) | signature fine but: the role cell is not exactly one of `ALLOWED_ROLES` in both the layout and reading-order text (`role_not_allowed`), the "Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας" cell (all its wrapped lines, above and below a centred label; never text from other columns) does not contain both `UNIVERSITY` and `DEPARTMENT`, in both the layout and reading-order text (`wrong_department`), card expired, a field could not be read, the student number is already registered, or the OCSP/CRL servers did not answer (`revocation_unavailable`) |
| **accepted** | everything above passes; role added |

HARICA is trusted only for the seal and APED only for the timestamp (separate
validation contexts). No OS trust store is used. pdftotext only ever sees bytes
whose signature already passed, and it reads them from stdin (no temp files).

**Pins and where they were confirmed (2026-11-12).** The two issuing CAs are the
service certificates listed as *granted* in the Greek EU Trusted List
(`https://www.eett.gr/tsl/tl-el.xml`, linked from the EU list of trusted lists),
which is a source independent of the HARICA/APED download sites:

| Pin | SHA-256 | Confirmed by |
|---|---|---|
| HARICA Qualified RSA Root CA 2021 (anchor) | `DC73BCAA…AA9EC5` | signs the TSL-listed eSeal CA (signature checked) |
| HARICA Qualified Certificates for eSeals RSA 2 (required in chain) | `7EF2A00A…5AD21C` | identical in the TSL (QC, granted) and at crt.harica.gr |
| APED Global Root CA (anchor) | `10B5F9C2…6AC32F` | signs the TSL-listed TSA CA |
| APED Qualified Timestamping Issuing CA (required in chain) | `617DF207…1BC662` | identical in the TSL (QTST, granted) |

The TSL's own XML signature was not verified; it was fetched over HTTPS from
eett.gr via the EU list. If the Ministry moves to a new eSeal CA, `/verify`
starts rejecting with `wrong_issuing_ca`: check the TSL and update the pin.

**Revocation.** OCSP/CRL are fetched from HARICA and APED on every `/verify`
("hard-fail"). A revoked certificate is rejected. If the servers do not answer,
an otherwise valid PDF goes to review as `revocation_unavailable`. These requests
carry only the Ministry's and APED's certificate serial numbers, the same for
every student, so they reveal nothing about who is verifying.

## Use it for your university

Three optional settings in your `.env` decide who gets the role. Leave them out
and the CEID defaults apply.

| Setting | What it is | Default |
|---|---|---|
| `ALLOWED_ROLES` | accepted values of the "Ιδιότητα Δικαιούχου" field, comma-separated | `ΠΡΟΠΤΥΧΙΑΚΟΣ` |
| `UNIVERSITY` | text that must appear in the "Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας" field | `ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ` |
| `DEPARTMENT` | text that must also appear there; empty means every department | `ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ ΠΛΗΡΟΦΟΡΙΚΗΣ` |

Accents, upper/lower case and extra spaces do not matter (`Μεταπτυχιακός` equals
`ΜΕΤΑΠΤΥΧΙΑΚΟΣ`), but the words must otherwise match the card exactly.

To set it up for your own server:

1. Open a student's Academic ID in Gov.gr Wallet (your own is fine) and note
   the "Ιδιότητα Δικαιούχου" value and the university and department words in
   "Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας".
2. Put them in `.env`. For example, undergraduate and postgraduate students of
   one department:

   ```
   ALLOWED_ROLES=ΠΡΟΠΤΥΧΙΑΚΟΣ,ΜΕΤΑΠΤΥΧΙΑΚΟΣ
   UNIVERSITY=ΕΘΝΙΚΟ ΚΑΙ ΚΑΠΟΔΙΣΤΡΙΑΚΟ ΠΑΝΕΠΙΣΤΗΜΙΟ ΑΘΗΝΩΝ
   DEPARTMENT=ΠΛΗΡΟΦΟΡΙΚΗΣ ΚΑΙ ΤΗΛΕΠΙΚΟΙΝΩΝΙΩΝ
   ```

   or every undergraduate of a university, whatever the department:

   ```
   ALLOWED_ROLES=ΠΡΟΠΤΥΧΙΑΚΟΣ
   UNIVERSITY=ΑΡΙΣΤΟΤΕΛΕΙΟ ΠΑΝΕΠΙΣΤΗΜΙΟ ΘΕΣΣΑΛΟΝΙΚΗΣ
   DEPARTMENT=
   ```

3. Check it before going live. Start the bot on a test server
   (`ENV_FILE=.env.test`, see below) and `/verify` with a fresh PDF, or run
   `uv run python scripts/diagnose_real_pdf.py /path/to/academic-id.pdf`, which
   uses the same settings and prints only yes/no checks, never the card's text.
   If the role or department does not match, the PDF goes to review with
   `role_not_allowed` or `wrong_department` instead of being accepted.
4. Change the wording that mentions CEID in `PRIVACY.md` before posting it in
   your server.

The examples above show the shape of the settings; copy the exact words from a
real card. Only CEID undergraduate cards have been tested with real documents.
If a department name wraps onto two lines on the card, that is fine: the bot
joins the lines before comparing. Choose text that is unique to your department
(for example `ΦΥΣΙΚΗΣ` alone would also match `ΙΑΤΡΙΚΗΣ ΦΥΣΙΚΗΣ` elsewhere).

## Run the bot

**1. Discord setup (once)**

- Developer Portal → New Application → Bot → copy the token. No privileged
  intents are needed (no message content, no members).
- Invite it with the `bot` and `applications.commands` scopes and the Manage Roles,
  View Channels and Send Messages permissions:
  `https://discord.com/oauth2/authorize?client_id=YOUR_APP_ID&scope=bot+applications.commands&permissions=268438528`
- To try it on a test server first, put that server's settings in `.env.test`
  (separate PEPPER and `DB_PATH=data/test-students.sqlite3`) and start it with
  `ENV_FILE=.env.test uv run python bot.py`.
- Server Settings → Roles: drag the bot's role **above** the student role.
- Create a private moderator channel the bot can post in.

**2. Configure**

```
cd ceid-verify-bot
cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Put the token, guild ID, student role ID, mod channel ID and the generated
PEPPER into `.env`. Back up the PEPPER somewhere safe: without it, the stored
hashes are useless; with it, someone could test student numbers against them.

**3. Create the database**

```
uv run python scripts/manage_db.py init
```

This creates `DB_PATH` (default `data/students.sqlite3`) with owner-only
permissions (0600). The bot also creates it on first start, so this step is
optional, but it checks that `PEPPER` and `DB_PATH` are valid before you go live.

**4. Run**

Requires Python 3.11+, [uv](https://docs.astral.sh/uv/) and `pdftotext` from
poppler (macOS: `brew install poppler`; Debian/Ubuntu: `apt install poppler-utils`).
If `pdftotext` is not on `PATH`, set `PDFTOTEXT=/full/path/to/pdftotext`.

```
uv sync
uv run python bot.py
```

The `/verify` command is registered to your guild on start-up. Logs look like
`verify status=accepted reason=ok` and nothing else about users.

**5. Tests**

```
uv run pytest
REAL_PDF=/path/to/your/academic-id.pdf uv run pytest tests/test_real_pdf.py -p no:cacheprovider --tb=line
```

The real-PDF tests read the file into memory and assert on status and reason
codes only. If the real PDF goes to review, this prints structure booleans
(never values) to show which field the parser missed:

```
uv run python scripts/diagnose_real_pdf.py /path/to/your/academic-id.pdf
```

## Database administration

`scripts/manage_db.py` reads `PEPPER` and `DB_PATH` from the same env file as the
bot (`ENV_FILE=.env.test` for the test server). It never prints student numbers
or hashes. Commands that need a student number ask for it with a hidden prompt,
so it does not end up in your shell history.

| Command | What it does |
|---|---|
| `init` | create the database and table (0600 permissions) |
| `stats` | number of registrations per academic year |
| `purge --before 2026` | delete registrations from academic years before 2026 (yearly renewal) |
| `purge --keep-current` | same, keeping only the current academic year (starts in September) |
| `check` | say whether a student number is registered (asks for it) |
| `unregister` | free a student number so it can verify again, e.g. after an `already_registered` review (asks for it) |

Example: `uv run python scripts/manage_db.py stats`. `purge` and `unregister`
ask for confirmation; add `--yes` to skip it. Removing a registration does not
remove the Discord role: do that in the server.

**Optional: Linux hosting** with `docker compose up -d --build` (read-only root
filesystem, no swap, only `./data` writable). Not tested yet. The container
runs as uid 10001, so create the data folder first with
`mkdir -p data && sudo chown 10001 data`. Run database commands inside it with
`docker compose run --rm bot /app/.venv/bin/python scripts/manage_db.py stats`.

## Known limits

- **Revocation needs network.** The bot must reach `ocsp.harica.gr`,
  `crl.harica.gr` and `crl.aped.gov.gr`; otherwise every PDF goes to review.
- **"Delete the bytes" is best effort.** Python drops the reference and the
  memory is freed, but it is not zeroed, and Discord keeps its own copy.
- **Exact match on the role field.** The possible values of "Ιδιότητα Δικαιούχου"
  are not published, so the field must equal one of `ALLOWED_ROLES` exactly; any
  other value goes to a moderator for review.
- **No official verifier for us.** The Ministry's "Έλεγχος Ακαδημαϊκής Ιδιότητας"
  web service is offered to other organisations' systems through the
  government interoperability centre, not to private projects like this one.
- **Bearer document.** A student can hand a fresh PDF to someone else. Freshness,
  one-time codes and one account per student number limit this but cannot stop it.
- **Replay memory is lost on restart.** A restart inside the freshness window
  would allow a second use of the same PDF, which then hits `already_registered`.
- **Replay is per download, not per document.** Two downloads of the same card
  have different signatures, so both pass the replay check; one account per
  student number is what stops the second one.
- **No automatic renewal.** Registrations are kept until you run
  `manage_db.py purge`; the bot never removes roles by itself.

## LLM usage

Parts of this project were drafted with LLM coding assistants and then reviewed
and tested by the maintainer. The bot itself does not use any LLM. Contributors
who use LLM tools must follow [`LLM_POLICY.md`](LLM_POLICY.md): above all, never
give an LLM a real Academic ID, student numbers or secrets.

## License

MIT, see [`LICENSE`](LICENSE).
