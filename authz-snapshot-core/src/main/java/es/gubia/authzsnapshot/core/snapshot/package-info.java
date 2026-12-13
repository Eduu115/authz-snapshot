/**
 * Reading, writing and comparing snapshot files (see {@code docs/snapshot-format.md}).
 *
 * <p>The snapshot is a Markdown rendering of an {@code AccessMatrix}. {@link
 * es.gubia.authzsnapshot.core.snapshot.SnapshotWriter} produces it deterministically, {@link
 * es.gubia.authzsnapshot.core.snapshot.SnapshotParser} reads it back strictly, and {@link
 * es.gubia.authzsnapshot.core.snapshot.SnapshotDiff} compares two matrices semantically.
 */
package es.gubia.authzsnapshot.core.snapshot;
