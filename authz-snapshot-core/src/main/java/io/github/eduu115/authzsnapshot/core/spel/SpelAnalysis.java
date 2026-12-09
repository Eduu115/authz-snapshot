package io.github.eduu115.authzsnapshot.core.spel;

import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Set;

/** The result of analysing one authorization expression. Immutable. */
public interface SpelAnalysis {

    /** The expression as given ({@code ""} for {@code null}). */
    String expression();

    /** Whether the expression parsed. When false, {@link #evaluate} is {@link Verdict#REVIEW} for everyone. */
    boolean parseable();

    /** True iff the expression parsed and every leaf is a known security predicate or literal. */
    boolean argumentIndependent();

    /**
     * Every authority the expression mentions through a known predicate, with the role prefix applied, sorted. For
     * example {@code hasRole('ADMIN')} gives {@code ROLE_ADMIN} and {@code hasAuthority('x')} gives {@code x}.
     */
    Set<String> referencedAuthorities();

    /** The terms that make the answer uncertain, human readable, deduplicated, in order of appearance. */
    List<String> unknownTerms();

    /** Evaluates for one caller. Never throws. {@link Verdict#REVIEW} only for unparseable expressions. */
    Verdict evaluate(SubjectFacts subject);

    /** A single-line rendering of the expression for snapshot explanations; stable across JVM runs. */
    String describe();
}
