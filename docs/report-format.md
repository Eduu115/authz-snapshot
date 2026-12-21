# Report formats: authz-report.json and authz.sarif

Every analysis writes two files to the report directory (`target` by default, `reportDir` / `authz.reportDir` to
change it). They are for tools and dashboards, not for review, and they are not committed: the reviewed record is the
snapshot ([snapshot-format.md](snapshot-format.md)), and accepted findings live in the baseline
([baseline-format.md](baseline-format.md)).

Both files list **every** finding of the analysis, including the ones the baseline accepts. Apply the baseline
yourself (match `baselineKey` against its `finding` entries) if your tool needs only the open ones.

## authz-report.json (formatVersion 1)

**formatVersion 1 is frozen from 0.1.0.** See [Compatibility](#compatibility).

```json
{
  "formatVersion": 1,
  "tool": { "name": "authz-snapshot", "version": "0.1.0" },
  "matrix": {
    "title": "golden",
    "notes": ["Custom filters, not interpreted: `RequestIdFilter`"],
    "subjects": [
      { "kind": "ANONYMOUS", "name": "anon" },
      { "kind": "AUTHENTICATED", "name": "auth" },
      { "kind": "AUTHORITY", "name": "ROLE_ADMIN" }
    ],
    "rows": [
      {
        "method": "PUT",
        "path": "/api/items/{id}",
        "conditions": "",
        "handler": "ItemController#update",
        "source": "MVC",
        "key": "PUT /api/items/{id}",
        "verdicts": { "anon": "DENY", "auth": "DENY", "ROLE_ADMIN": "ALLOW" },
        "explanation": "http c3 /api/items/** permitAll · @PreAuthorize(hasAnyRole('TEACHER','ADMIN'))"
      }
    ]
  },
  "findings": [
    {
      "ruleId": "AZ001",
      "severity": "WARNING",
      "baselineKey": "AZ001 PUT /api/items/{id}",
      "endpoint": "PUT /api/items/{id}",
      "target": null,
      "message": "PUT /api/items/{id} changes an object identified by a path variable and is allowed for certain to ...",
      "remediation": "If users must only change their own objects, check ownership: ...",
      "location": { "className": "com.example.web.ItemController", "methodName": "update", "line": 45 }
    }
  ],
  "warnings": []
}
```

The output is pretty-printed UTF-8 JSON with a final newline, and is the same for the same analysis.

### Fields

| Field | Type | Meaning |
|---|---|---|
| `formatVersion` | integer | `1`. Check it first; a reader for version 1 must refuse any other value. |
| `tool.name` | string | Always `authz-snapshot`. |
| `tool.version` | string | The library version, or `dev` when it is unknown (a build from source). |
| `matrix.title` | string | The snapshot title. May be empty. |
| `matrix.notes` | array of strings | The snapshot notes, in order (the custom-subjects line of the snapshot is not a note). |
| `matrix.subjects` | array of objects | The columns, in canonical order. `kind` is `ANONYMOUS`, `AUTHENTICATED`, `AUTHORITY` or `CUSTOM`; `name` is the column label, unique in the matrix. |
| `matrix.rows` | array of objects | One per endpoint, in canonical order (as in the snapshot). |
| `rows[].method` | string | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` or `TRACE`. |
| `rows[].path` | string | The path pattern, starting with `/`. |
| `rows[].conditions` | string | Extra request conditions, `""` when there are none. |
| `rows[].handler` | string | The handler label; `-` when there is none. |
| `rows[].source` | string | Where the endpoint was found: `MVC`, `ACTUATOR`, `ROUTER_FUNCTION` or `OTHER`. Not in the snapshot. |
| `rows[].key` | string | The endpoint key, `<method> <path>` plus ` [<conditions>]`: the identity used by diffs and baseline keys. |
| `rows[].verdicts` | object | Subject name → `ALLOW`, `DENY`, `CONDITIONAL` (`?`) or `REVIEW` (`!`). One entry per subject. |
| `rows[].explanation` | string | The Why text of the snapshot. |
| `findings` | array of objects | Every finding, sorted by `baselineKey`. |
| `findings[].ruleId` | string | `AZ001`...`AZ007` today; always `AZ` and three digits. |
| `findings[].severity` | string | `INFO`, `WARNING` or `ERROR`. The same rule can report different severities (AZ005). |
| `findings[].baselineKey` | string | The key a baseline entry uses to accept it (see [baseline-format.md](baseline-format.md#finding-keys)). |
| `findings[].endpoint` | string or null | The key of the endpoint it is about. |
| `findings[].target` | string or null | What it is about when that is not an endpoint, such as the matcher of a dead HTTP rule (AZ005). At most one of `endpoint` and `target` is set; both are null for an application-wide finding (AZ004). |
| `findings[].message` | string | What is wrong. Human text: may change in any version. |
| `findings[].remediation` | string | How to fix it. Human text: may change in any version. |
| `findings[].location` | object or null | The source to annotate. `className` is the fully qualified (binary) class name, `methodName` is null for a class-level location, `line` is 1-based or `0` when unknown. |
| `warnings` | array of strings | Problems that did not stop the analysis and explain its `!` cells, in order. Added in 0.1.0-RC2: a report written by RC1 has no such field. |

### Reading it

- **Ignore unknown fields.** Fields are added within formatVersion 1 (`warnings` was); a reader that rejects unknown
  fields will break on a minor upgrade. `rows[].verdicts` is the exception: its keys are the `name`s in
  `matrix.subjects`, never fields.
- **Tolerate new rule ids and new `source` values.** New rules (AZ008 and later) and new discovery sources may appear
  within formatVersion 1.
- Treat `message`, `remediation` and `explanation` as display text. Match findings by `ruleId` and `baselineKey`, rows
  by `key`.

### Compatibility

formatVersion 1 is frozen from 0.1.0. Within it, a later version may:

- add fields to any object except `rows[].verdicts`, whose keys are subject names (one per column), not fields;
- add values to `findings[].ruleId` and `rows[].source`;
- change the human texts (`message`, `remediation`, `explanation`, `warnings`).

Anything else is a new formatVersion: removing, renaming or retyping a field, changing what a field means, a field
becoming nullable, or a new value of `method`, `verdicts`, `subjects[].kind` or `severity`. The frozen sample
`authz-snapshot-core/src/test/resources/format1/authz-report.json` is checked by every build: the current writer must
still produce every one of its fields, with the same value.

## authz.sarif

The SARIF file follows [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)
(it is validated against the OASIS schema in the tests) and is meant for GitHub code scanning. It has one run whose
driver is `authz-snapshot`, with the rule catalog as `tool.driver.rules`, and one result per finding.

The stable part is what code scanning uses to identify an alert:

- the **rule ids** `AZ001`...`AZ007` (`result.ruleId`, `rules[].id`), which keep their meaning forever (a new check
  gets a new id);
- the **fingerprint** `partialFingerprints["authzBaselineKey/v1"]`, whose value is the finding's baseline key, so an
  alert follows its finding across commits even when lines move.

Everything else (rule names and descriptions, messages, levels, locations, the order of results) may change in any
version. Levels map severities as `ERROR` → `error`, `WARNING` → `warning`, `INFO` → `note`. A finding with a source
location points to `src/main/java/<class path>.java` and its line; one without a location gets a logical location
named after its endpoint key, its target, or `application`.
