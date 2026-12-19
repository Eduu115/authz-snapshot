/**
 * Checks the authorization snapshot of a Spring application from a JUnit 5 test.
 *
 * <p><strong>API.</strong> This package is the stable API of authz-snapshot for 0.x: {@link
 * es.gubia.authzsnapshot.junit.AuthzSnapshotTest} and {@link es.gubia.authzsnapshot.junit.AuthzSnapshot} with their
 * attributes, and the {@code assert} methods of {@link es.gubia.authzsnapshot.junit.AuthzReport}, with the {@link
 * es.gubia.authzsnapshot.core.model.Severity} they take. The file formats (snapshot, baseline, properties, reports) are
 * part of the contract too. Methods of {@code AuthzReport} that return types of other packages are for tooling and may
 * change, and so may {@code AuthzSnapshotExtension}. Every other package of the library ({@code core}, {@code
 * servlet}, {@code junit.slice}) is internal and may change in any release.
 */
package es.gubia.authzsnapshot.junit;
