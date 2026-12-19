/**
 * The domain model shared by every module: endpoints, subjects, verdicts, the access matrix and findings.
 *
 * <p>This package has no dependency on Spring. Everything here is immutable and validated on construction, so a
 * matrix can be compared, written and parsed without defensive checks elsewhere.
 *
 * <p><strong>Internal.</strong> The public types here are public only because the modules of this library call each
 * other. They are not API and may change or disappear in any release. Tests use {@code es.gubia.authzsnapshot.junit}.
 * The one exception is {@link es.gubia.authzsnapshot.core.model.Severity}, the parameter of
 * {@code AuthzReport.assertNoFindings(Severity)}, which is stable.
 */
package es.gubia.authzsnapshot.core.model;
