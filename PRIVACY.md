# Privacy note: student verification

To get the **student** role you run `/verify` and attach the Academic ID PDF you
downloaded from Gov.gr Wallet. This note says plainly what happens to it.

## Discord keeps a copy of what you upload

When you attach a file to a slash command, **Discord uploads it to its own
servers**, the same as any attachment. Our bot cannot stop that and cannot delete
Discord's copy. The PDF contains your name, student number, academic ID number,
address and photo. If you are not comfortable with Discord holding that file, do
not use `/verify`: ask a moderator to verify you another way.

## What the bot checks

- The PDF carries the digital seal of the Ministry of Digital Governance, chained
  to the qualified HARICA root, with a trusted timestamp from APED.
- It was downloaded recently (by default within the last hour) and has not been edited.
- "Ιδιότητα Δικαιούχου" is ΠΡΟΠΤΥΧΙΑΚΟΣ, the department is Computer Engineering and
  Informatics at the University of Patras, and the card has not expired.
  <!-- Server admins: change this line to match your ALLOWED_ROLES, UNIVERSITY and DEPARTMENT. -->

## What the bot keeps

| Kept | Where | Why |
|---|---|---|
| A keyed hash (HMAC) of your student number | Database | So one student number gets one account |
| The academic year you verified in | Database | So old registrations can be deleted when the academic year changes |
| A keyed hash of the PDF's signature (not of its contents) | Memory, for the freshness window plus 30 minutes (90 minutes by default) | So the same file cannot be used twice |

To check that the Ministry's certificate has not been revoked, the bot asks
HARICA and APED (the certificate authorities) for its status. That request
contains only the Ministry's certificate number, which is the same for every
student, so it says nothing about you.

The database row is **not linked to your Discord account**. Nobody, including
the admins, can look up which account belongs to which student number from it.

## What the bot does not keep

Your name, student number in clear, academic ID number, address, photo, or the
PDF itself. The file is read into memory, checked, and dropped. It is never
written to disk, and logs record only "accepted", "review" or "rejected" plus a
short reason code.

## If a moderator needs to check

If the bot cannot decide automatically (for example, your student number is
already registered to another account), a moderator sees only your Discord
mention and a reason code, such as `already_registered`, and will contact you.

## Do not share your PDF

The PDF works for whoever holds it. Do not post it or send it to anyone else.
