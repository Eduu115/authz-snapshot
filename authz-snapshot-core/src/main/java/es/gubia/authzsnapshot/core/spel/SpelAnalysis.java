package es.gubia.authzsnapshot.core.spel;

import es.gubia.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Set;

/** The result of analysing one authorization expression. Immutable. */
public interface SpelAnalysis {

    /** The expression as given ({@code ""} for {@code null}). */
    String expression();

    /** Whether the expression parsed. When false, {@link #evaluate} is {@link Verdict#REVIEW} for everyone. */
    boolean parseable();

    /**
     * True iff the expression parsed and every leaf is a known security predicate, a literal or a {@linkplain
     * #contextReads() context read}. Such an expression depends neither on the method arguments nor on who the caller
     * is beyond their authorities, so whoever holds the application context can ask Spring for the answer.
     */
    boolean argumentIndependent();

    /**
     * Reads of a bean or a static field with no method call in them, such as {@code @roles.ADMIN},
     * {@code @config.security.admin} or {@code T(com.example.Roles).ADMIN}, as written, deduplicated, in order of
     * appearance. Only the application context can tell their value, so {@link #evaluate} treats them as unknown.
     */
    List<String> contextReads();

    /**
     * The names of the beans the {@linkplain #contextReads() context reads} start from, deduplicated, in order of
     * appearance: {@code roles} for {@code @roles.ADMIN}, {@code factory} for {@code &factory.type}. A static field
     * read names no bean, and neither does a bean that is only called ({@code @bean.check()}), which is no read.
     */
    List<String> contextReadBeans();

    /** The context reads passed to an authority predicate, whose value names authorities, in order of appearance. */
    List<AuthorityRead> authorityReads();

    /**
     * Every authority the expression mentions through a known predicate, with the role prefix applied, sorted. For
     * example {@code hasRole('ADMIN')} gives {@code ROLE_ADMIN} and {@code hasAuthority('x')} gives {@code x}. Only
     * literals: authorities named through a context read are in {@link #authorityReads()}.
     */
    Set<String> referencedAuthorities();

    /** The terms that make the answer uncertain, human readable, deduplicated, in order of appearance. */
    List<String> unknownTerms();

    /**
     * Evaluates for one caller without the application context: unknown terms and context reads are
     * {@link Verdict#CONDITIONAL}. Never throws. {@link Verdict#REVIEW} only for unparseable expressions.
     */
    Verdict evaluate(SubjectFacts subject);

    /** A single-line rendering of the expression for snapshot explanations; stable across JVM runs. */
    String describe();
}
