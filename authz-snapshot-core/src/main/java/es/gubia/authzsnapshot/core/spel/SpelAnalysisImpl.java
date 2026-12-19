package es.gubia.authzsnapshot.core.spel;

import es.gubia.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/** The immutable result of {@link SpelAuthorizationAnalyzer#analyze}, holding a small expression tree. */
final class SpelAnalysisImpl implements SpelAnalysis {

    sealed interface Node permits Literal, Trust, Authorities, And, Or, Not, Unknown {
        Verdict evaluate(SubjectFacts subject);
    }

    enum TrustKind {
        AUTHENTICATED,
        ANONYMOUS,
        FULLY_AUTHENTICATED,
        REMEMBER_ME
    }

    record Literal(boolean value) implements Node {
        @Override
        public Verdict evaluate(SubjectFacts subject) {
            return value ? Verdict.ALLOW : Verdict.DENY;
        }
    }

    record Trust(TrustKind kind) implements Node {
        @Override
        public Verdict evaluate(SubjectFacts subject) {
            boolean granted = switch (kind) {
                case AUTHENTICATED -> subject.authenticated();
                case ANONYMOUS -> subject.anonymous();
                case FULLY_AUTHENTICATED -> subject.fullyAuthenticated();
                case REMEMBER_ME -> subject.rememberMe();
            };
            return granted ? Verdict.ALLOW : Verdict.DENY;
        }
    }

    /** hasAnyX (all=false) or hasAllX (all=true) over fully resolved authority names. */
    record Authorities(List<String> names, boolean all) implements Node {
        @Override
        public Verdict evaluate(SubjectFacts subject) {
            boolean granted = all
                    ? subject.authorities().containsAll(names)
                    : names.stream().anyMatch(subject.authorities()::contains);
            return granted ? Verdict.ALLOW : Verdict.DENY;
        }
    }

    record And(Node left, Node right) implements Node {
        @Override
        public Verdict evaluate(SubjectFacts subject) {
            return left.evaluate(subject).and(right.evaluate(subject));
        }
    }

    record Or(Node left, Node right) implements Node {
        @Override
        public Verdict evaluate(SubjectFacts subject) {
            return left.evaluate(subject).or(right.evaluate(subject));
        }
    }

    record Not(Node child) implements Node {
        @Override
        public Verdict evaluate(SubjectFacts subject) {
            return child.evaluate(subject).not();
        }
    }

    /** Anything that cannot be known statically, including a context read. */
    record Unknown() implements Node {
        @Override
        public Verdict evaluate(SubjectFacts subject) {
            return Verdict.CONDITIONAL;
        }
    }

    static final Node UNKNOWN = new Unknown();

    private final String expression;
    private final Node root; // null when unparseable
    private final Set<String> authorities;
    private final List<String> unknownTerms;
    private final boolean hasUnknown;
    private final List<String> contextReads;
    private final List<String> contextReadBeans;
    private final List<AuthorityRead> authorityReads;

    SpelAnalysisImpl(
            String expression,
            Node root,
            Set<String> authorities,
            List<String> terms,
            boolean hasUnknown,
            List<String> contextReads,
            List<String> contextReadBeans,
            List<AuthorityRead> authorityReads) {
        this.expression = expression;
        this.root = root;
        this.authorities = java.util.Collections.unmodifiableSet(new TreeSet<>(authorities));
        this.unknownTerms = terms;
        this.hasUnknown = hasUnknown;
        this.contextReads = List.copyOf(contextReads);
        this.contextReadBeans = List.copyOf(contextReadBeans);
        this.authorityReads = List.copyOf(authorityReads);
    }

    static SpelAnalysisImpl unparseable(String expression) {
        return new SpelAnalysisImpl(expression, null, Set.of(), List.of(), false, List.of(), List.of(), List.of());
    }

    @Override
    public String expression() {
        return expression;
    }

    @Override
    public boolean parseable() {
        return root != null;
    }

    @Override
    public boolean argumentIndependent() {
        return root != null && !hasUnknown;
    }

    @Override
    public Set<String> referencedAuthorities() {
        return authorities;
    }

    @Override
    public List<String> contextReads() {
        return contextReads;
    }

    @Override
    public List<String> contextReadBeans() {
        return contextReadBeans;
    }

    @Override
    public List<AuthorityRead> authorityReads() {
        return authorityReads;
    }

    @Override
    public List<String> unknownTerms() {
        return unknownTerms;
    }

    @Override
    public Verdict evaluate(SubjectFacts subject) {
        java.util.Objects.requireNonNull(subject, "subject");
        return root == null ? Verdict.REVIEW : root.evaluate(subject);
    }

    @Override
    public String describe() {
        return normalizeWhitespace(expression);
    }

    /** Collapses whitespace outside string literals and puts everything on one line. */
    static String normalizeWhitespace(String text) {
        StringBuilder out = new StringBuilder(text.length());
        char quote = 0;
        boolean pendingSpace = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                out.append(c == '\n' || c == '\r' || c == '\t' ? ' ' : c);
                if (c == quote) {
                    quote = 0; // a doubled quote reopens on the next character, which is fine for output
                }
            } else if (Character.isWhitespace(c)) {
                pendingSpace = out.length() > 0;
            } else {
                if (pendingSpace) {
                    out.append(' ');
                    pendingSpace = false;
                }
                out.append(c);
                if (c == '\'' || c == '"') {
                    quote = c;
                }
            }
        }
        return out.toString();
    }
}
