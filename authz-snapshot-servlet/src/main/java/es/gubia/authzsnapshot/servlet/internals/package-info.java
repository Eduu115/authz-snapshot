/**
 * Every access to private fields of Spring Security lives in this package (design §5), with one adapter for Security
 * 6.5 and one for 7.x chosen by {@code SpringSecurityCoreVersion}. If an adapter cannot read something, it throws
 * {@link es.gubia.authzsnapshot.servlet.internals.SecurityInternalsException}: callers degrade the
 * explanations and keep the black box, they never guess.
 *
 * <p><strong>Internal.</strong> The public types here are public only because the modules of this library call each
 * other. They are not API and may change or disappear in any release. Tests use {@code es.gubia.authzsnapshot.junit}.
 */
package es.gubia.authzsnapshot.servlet.internals;
