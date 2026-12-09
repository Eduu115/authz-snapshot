/**
 * Reading, writing and comparing snapshot files (see {@code docs/snapshot-format.md}).
 *
 * <p>The snapshot is a Markdown rendering of an {@code AccessMatrix}. {@link
 * io.github.eduu115.authzsnapshot.core.snapshot.SnapshotWriter} produces it deterministically, {@link
 * io.github.eduu115.authzsnapshot.core.snapshot.SnapshotParser} reads it back strictly, and {@link
 * io.github.eduu115.authzsnapshot.core.snapshot.SnapshotDiff} compares two matrices semantically.
 */
package io.github.eduu115.authzsnapshot.core.snapshot;
