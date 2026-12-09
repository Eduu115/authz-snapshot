package io.github.eduu115.authzsnapshot.core.model;

/**
 * The outcome of an access decision for one subject on one endpoint.
 *
 * <p>Verdicts form a three-valued logic (Kleene) extended with {@link #REVIEW}: {@link #ALLOW} and {@link #DENY} are
 * certain, {@link #CONDITIONAL} means the outcome depends on something the analysis cannot know statically (method
 * arguments, the concrete principal, a custom bean), and {@link #REVIEW} means the analysis itself is not trustworthy
 * for this cell. A tool that reports security must never turn uncertainty into a definite answer, so the combinators
 * below propagate uncertainty unless a certain operand decides the result on its own.
 */
public enum Verdict {
    ALLOW("✓"),
    DENY("✗"),
    CONDITIONAL("?"),
    REVIEW("!");

    private final String symbol;

    Verdict(String symbol) {
        this.symbol = symbol;
    }

    /** The single-character symbol used in snapshot files. */
    public String symbol() {
        return symbol;
    }

    /**
     * Parses a snapshot symbol.
     *
     * @throws IllegalArgumentException if the symbol is unknown
     */
    public static Verdict fromSymbol(String symbol) {
        for (Verdict verdict : values()) {
            if (verdict.symbol.equals(symbol)) {
                return verdict;
            }
        }
        throw new IllegalArgumentException("Unknown verdict symbol: '" + symbol + "'");
    }

    /**
     * Both sides must grant access, as when an HTTP rule and a method annotation both guard an endpoint. A certain
     * {@link #DENY} decides on its own; otherwise {@link #REVIEW} wins over {@link #CONDITIONAL}, which wins over
     * {@link #ALLOW}.
     */
    public Verdict and(Verdict other) {
        if (this == DENY || other == DENY) {
            return DENY;
        }
        if (this == REVIEW || other == REVIEW) {
            return REVIEW;
        }
        if (this == CONDITIONAL || other == CONDITIONAL) {
            return CONDITIONAL;
        }
        return ALLOW;
    }

    /**
     * Either side grants access, as in a SpEL {@code or}. A certain {@link #ALLOW} decides on its own; otherwise
     * {@link #REVIEW} wins over {@link #CONDITIONAL}, which wins over {@link #DENY}.
     */
    public Verdict or(Verdict other) {
        if (this == ALLOW || other == ALLOW) {
            return ALLOW;
        }
        if (this == REVIEW || other == REVIEW) {
            return REVIEW;
        }
        if (this == CONDITIONAL || other == CONDITIONAL) {
            return CONDITIONAL;
        }
        return DENY;
    }

    /** Logical negation. Uncertain verdicts stay uncertain. */
    public Verdict not() {
        return switch (this) {
            case ALLOW -> DENY;
            case DENY -> ALLOW;
            case CONDITIONAL, REVIEW -> this;
        };
    }

    /** Whether this verdict is certain ({@link #ALLOW} or {@link #DENY}). */
    public boolean isCertain() {
        return this == ALLOW || this == DENY;
    }
}
