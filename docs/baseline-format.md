# Baseline file format (formatVersion 1)

`authz-baseline.json` lists the findings a team has consciously accepted, each with the reason. It is committed next to
the snapshot and reviewed like code: an accepted finding no longer fails `assertNoFindings`, so every entry must say
why it is fine.

**formatVersion 1 is frozen from 0.1.0.** See [Compatibility](#compatibility). The snapshot itself is described in
[snapshot-format.md](snapshot-format.md), the generated reports in [report-format.md](report-format.md).

## Example

```json
{
  "formatVersion": 1,
  "accepted": [
    {
      "finding": "AZ001 PUT /api/items/{id}",
      "justification": "Teachers and admins may edit any item; ownership is not a concept for items."
    },
    {
      "finding": "AZ002 POST /public/feedback",
      "justification": "Public feedback form. Rate limited per IP by the gateway."
    },
    {
      "finding": "AZ005 /api/typo/**",
      "justification": "Defensive rule for the typo endpoints that only exist in the legacy profile."
    }
  ]
}
```

You rarely write an entry from scratch: when `assertNoFindings` fails, its message prints the entries to paste, with
`<why this is intended>` as the justification to replace.

## Schema

The file is one JSON object (RFC 8259, UTF-8) with exactly these fields:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `formatVersion` | integer | yes | Must be `1`. |
| `accepted` | array of entries | yes | May be empty. |

Each entry is an object with exactly these fields:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `finding` | string | yes | The finding key it accepts (below). Not blank. |
| `justification` | string | yes | Why the finding is acceptable. Not blank (whitespace only is blank). May contain line breaks (`\n`). |

As a JSON Schema (draft 2020-12):

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["formatVersion", "accepted"],
  "properties": {
    "formatVersion": { "const": 1 },
    "accepted": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["finding", "justification"],
        "properties": {
          "finding": { "type": "string", "pattern": "\\S" },
          "justification": { "type": "string", "pattern": "\\S" }
        }
      }
    }
  }
}
```

The schema cannot express one more rule: two entries must not have the same `finding`.

### Reading is strict

A baseline silences findings, so a reader never guesses. The file is read as UTF-8 without a byte order mark. These
are errors that fail the test, with a message that says where (`accepted[3] needs a string "justification"`, for
example):

- invalid JSON, including comments, trailing commas and duplicate keys in one object;
- a UTF-8 byte order mark: it is not JSON whitespace, so it is an unexpected character at line 1, column 1;
- a missing `formatVersion`, or any value other than the integer `1` (`"1"` and `1.0` are errors too);
- a missing `accepted` array;
- an unknown field, in the root object or in an entry (a typo such as `"justificaton"` is caught, not ignored);
- a missing, non-string or blank `finding` or `justification`;
- two entries with the same `finding`.

The order of the entries does not matter to a reader. The tool writes them sorted by `finding` (UTF-16 code unit
order), with two-space indentation and a final newline, so a printed baseline diffs cleanly.

A missing file is an empty baseline, not an error. Bytes that are not valid UTF-8 are an error too, reported without
a position.

## Finding keys

The `finding` value is the finding's baseline key: the rule id, then what the finding is about. It deliberately leaves
out the message and the severity, so a reworded message or a new severity never invalidates an entry. An endpoint key
is the snapshot's Method and Path cells, unescaped: `<METHOD> <path>`, plus ` [<conditions>]` when the endpoint has
conditions. The cell escapes of the snapshot (`\|`, `\\`) are not used, so `GET /files/{ext:json|xml}` is written
`/files/{ext:json\|xml}` in the Path cell and `AZ001 GET /files/{ext:json|xml}` as a key (in JSON, a `\` in a key is
written `\\` as in any JSON string).

| Rule | Key | Example |
|---|---|---|
| AZ001 | `AZ001 <endpoint key>` | `AZ001 PUT /api/items/{id}` |
| AZ002 | `AZ002 <endpoint key>` | `AZ002 POST /public/feedback` |
| AZ003 | `AZ003 <endpoint key>` | `AZ003 POST /api/items [consumes=application/json]` |
| AZ004 | `AZ004` (the whole application) | `AZ004` |
| AZ005 | `AZ005 <matcher>` (the dead HTTP rule's matcher, as in the Why column) | `AZ005 /api/typo/**`, `AZ005 GET /api/legacy/**` |
| AZ006 | `AZ006 <endpoint key>` | `AZ006 GET /actuator/beans` |
| AZ007 | `AZ007 <endpoint key>` | `AZ007 GET /ignored/ping` |

AZ005 names the rule by its matcher (whitespace collapsed), not by its position. Only when several dead rules share a
matcher is the key made unique: with the chain when they are in different chains (`AZ005 /x/** (c2)`), with the chain
and rule number when they are in the same chain (`AZ005 /x/** (c2#4)`). Only dead rules are counted, so:

- inserting or removing a rule that is not dead, or a dead rule with another matcher, never changes the key;
- another dead rule with the same matcher (a new rule, or an existing one that stops deciding endpoints) adds the
  suffix, and the entry without it goes stale; when one of two such rules stops being dead, the other loses its
  suffix;
- a suffixed key also changes when a chain is inserted before its chain, and a `(cN#M)` key when any rule, dead or
  not, is inserted before it in its chain.

Keys are compared as exact strings. A key is not validated against the rules: an entry for a rule id that does not
exist, or with a typo in the path, is valid JSON and simply never matches, so it is reported as stale.

## What happens to each entry

`assertNoFindings(minimum)` splits the findings of the analysis with the baseline:

- **Accepted:** a finding whose key equals an entry's `finding`. It does not fail the test, whatever its severity.
- **Remaining:** every other finding. Those at or above `minimum` fail the test; the message lists them and prints the
  entries to paste if they are intended.
- **Stale:** an entry that matches no finding (the endpoint was removed, the rule was fixed, or the key has a typo).
  It does not fail the test: it is reported as a notice (a JUnit report entry and a
  `[authz-snapshot] Stale baseline entry ...` line on the console) that says to remove it, so baselines do not rot.

The baseline is only read by `assertNoFindings`. `authz-report.json` and `authz.sarif` list every finding, accepted or
not (see [report-format.md](report-format.md)).

## Compatibility

formatVersion 1 is frozen from 0.1.0. Every later 0.x and 1.x version reads every formatVersion-1 baseline, and an
entry keeps accepting the same finding. The frozen sample `authz-snapshot-core/src/test/resources/format1/authz-baseline.json`
is read by every build to hold this promise.

Because reading is strict, a new field, even an optional one, would make the file unreadable for 0.1.0 and is
therefore a new formatVersion. A newer tool keeps reading formatVersion 1.

Finding keys are part of the contract too. A change to how a rule builds its key (for example to how an endpoint key
or an AZ005 matcher is written) would turn existing entries stale and needs the same care as a format change: avoid
it, and if it cannot be avoided, announce it in [CHANGELOG.md](../CHANGELOG.md) with the old and new key. New rules
(AZ008 and later) add new keys and break nothing.
