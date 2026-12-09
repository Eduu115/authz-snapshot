/**
 * A three-valued evaluator for Spring Security authorization expressions.
 *
 * <p>Expressions are parsed with the SpEL parser but evaluated by this package, never by Spring Security: every leaf
 * that is a known security predicate gets a certain answer, and everything else (method arguments, beans, the concrete
 * principal) is {@code CONDITIONAL}. The known predicates are checked against the real implementation by a
 * differential test.
 */
package io.github.eduu115.authzsnapshot.core.spel;
