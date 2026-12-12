/**
 * The domain model shared by every module: endpoints, subjects, verdicts, the access matrix and findings.
 *
 * <p>This package has no dependency on Spring. Everything here is immutable and validated on construction, so a
 * matrix can be compared, written and parsed without defensive checks elsewhere.
 */
package es.gubia.authzsnapshot.core.model;
