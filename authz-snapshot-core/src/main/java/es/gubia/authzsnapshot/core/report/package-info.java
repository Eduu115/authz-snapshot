/**
 * Reports built from an access matrix and its findings: the rule catalog, the JSON report, SARIF for code scanning,
 * and the baseline of accepted findings.
 *
 * <p>Nothing here depends on a JSON library; the {@code json} sub-package holds a tiny internal writer and reader.
 *
 * <p><strong>Internal.</strong> The public types here are public only because the modules of this library call each
 * other. They are not API and may change or disappear in any release. Tests use {@code es.gubia.authzsnapshot.junit}.
 */
package es.gubia.authzsnapshot.core.report;
