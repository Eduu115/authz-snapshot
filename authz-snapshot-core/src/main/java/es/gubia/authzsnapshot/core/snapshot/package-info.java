/**
 * Reading, writing and comparing snapshot files (see {@code docs/snapshot-format.md}).
 *
 * <p>The snapshot is a Markdown rendering of an {@code AccessMatrix}. {@link
 * es.gubia.authzsnapshot.core.snapshot.SnapshotWriter} produces it deterministically, {@link
 * es.gubia.authzsnapshot.core.snapshot.SnapshotParser} reads it back strictly, and {@link
 * es.gubia.authzsnapshot.core.snapshot.SnapshotDiff} compares two matrices semantically.
 *
 * <p><strong>Internal.</strong> The public types here are public only because the modules of this library call each
 * other. They are not API and may change or disappear in any release. Tests use {@code es.gubia.authzsnapshot.junit}.
 */
package es.gubia.authzsnapshot.core.snapshot;
