/**
 * Every access to private fields of Spring Security lives in this package (design §5), with one adapter for Security
 * 6.5 and one for 7.x chosen by {@code SpringSecurityCoreVersion}. If an adapter cannot read something, it throws
 * {@link io.github.eduu115.authzsnapshot.servlet.internals.SecurityInternalsException}: callers degrade the
 * explanations and keep the black box, they never guess.
 */
package io.github.eduu115.authzsnapshot.servlet.internals;
