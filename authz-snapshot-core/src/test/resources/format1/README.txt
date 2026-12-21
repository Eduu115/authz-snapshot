DO NOT EDIT: frozen format-1 samples.

These files hold the compatibility promise of docs/snapshot-format.md, docs/baseline-format.md and
docs/report-format.md: every later 0.x/1.x version must read them. FormatOneSamplesTest checks their SHA-256, so an
edit fails the build on purpose. If the code no longer reads one of them, the change to the code is the bug, not the
sample. To cover something new, add a new sample file next to these ones (and its hash to the test).

authz-snapshot-0.1.0-RC1.md      fixtures/golden/expected/authz-snapshot.md at tag v0.1.0-RC1 (positional Why,
                                 for example "http c3#5 authenticated").
authz-snapshot-0.1.0-RC2.md      the same file at tag v0.1.0-RC2 (matcher Why, for example
                                 "http c3 GET /api/items/** authenticated"); identical on main at 0.1.0-SNAPSHOT.
authz-snapshot-edge-cases.md     written by SnapshotWriter at 0.1.0-SNAPSHOT: empty title, custom subjects, conditions
                                 (with brackets), a regex path, escaped | and \, every verdict, an empty Why.
authz-baseline.json              written by BaselineCodec at 0.1.0-SNAPSHOT: the golden findings accepted, plus one
                                 entry (AZ004) that matches no golden finding, i.e. a stale entry.
authz-report.json                written by JsonReport at 0.1.0-SNAPSHOT (tool version "0.1.0-RC2", same code) for the
                                 golden matrix and the golden findings of fixtures/golden/expected/findings.txt.
authz-report-golden.json         written by a real run of fixtures/golden/boot4 at 0.1.0-SNAPSHOT (tool version
                                 "0.1.0-SNAPSHOT"): the same access as the RC2 snapshot, with the real endpoint
                                 sources (ACTUATOR for /actuator) and the golden findings.
authz-report-edge-cases.json     written by JsonReport at 0.1.0-SNAPSHOT for a hand-made matrix: every endpoint source,
                                 every subject kind (a custom subject included), conditions and a regex path, an AZ004
                                 with no endpoint, target or location, a location with no method name and line 0, and
                                 two warnings.

Note: authz-report.json was written from the matrix parsed back from the snapshot, which does not store the endpoint
source, so every row there says "MVC", the actuator rows too. A real report says "ACTUATOR" for them: see
authz-report-golden.json.
