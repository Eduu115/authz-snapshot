/**
 * A three-valued evaluator for Spring Security authorization expressions.
 *
 * <p>Expressions are parsed with the SpEL parser but evaluated by this package, never by Spring Security: every leaf
 * that is a known security predicate gets a certain answer, and everything else (method arguments, beans, the concrete
 * principal) is {@code CONDITIONAL}. The known predicates are checked against the real implementation by a
 * differential test. Bean and static field reads ({@code @roles.ADMIN}) are listed apart: they are unknown here but
 * do not depend on the method arguments, so a caller holding the application context can let Spring decide.
 *
 * <p><strong>Internal.</strong> The public types here are public only because the modules of this library call each
 * other. They are not API and may change or disappear in any release. Tests use {@code es.gubia.authzsnapshot.junit}.
 */
package es.gubia.authzsnapshot.core.spel;
