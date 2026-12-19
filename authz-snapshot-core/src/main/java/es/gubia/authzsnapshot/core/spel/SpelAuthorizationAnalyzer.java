package es.gubia.authzsnapshot.core.spel;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.ast.BeanReference;
import org.springframework.expression.spel.ast.BooleanLiteral;
import org.springframework.expression.spel.ast.CompoundExpression;
import org.springframework.expression.spel.ast.IntLiteral;
import org.springframework.expression.spel.ast.Literal;
import org.springframework.expression.spel.ast.LongLiteral;
import org.springframework.expression.spel.ast.MethodReference;
import org.springframework.expression.spel.ast.OpAnd;
import org.springframework.expression.spel.ast.OpEQ;
import org.springframework.expression.spel.ast.OpGE;
import org.springframework.expression.spel.ast.OpGT;
import org.springframework.expression.spel.ast.OpLE;
import org.springframework.expression.spel.ast.OpLT;
import org.springframework.expression.spel.ast.OpNE;
import org.springframework.expression.spel.ast.OpOr;
import org.springframework.expression.spel.ast.OperatorNot;
import org.springframework.expression.spel.ast.PropertyOrFieldReference;
import org.springframework.expression.spel.ast.StringLiteral;
import org.springframework.expression.spel.ast.TypeReference;
import org.springframework.expression.spel.ast.VariableReference;
import org.springframework.expression.spel.standard.SpelExpression;
import org.springframework.expression.spel.standard.SpelExpressionParser;

/**
 * Analyses Spring Security authorization expressions ({@code @PreAuthorize}, {@code access(...)}) without running
 * them. The expression is parsed with the SpEL parser and then evaluated by {@link SpelAnalysis#evaluate}, not by
 * Spring Security, so that anything that depends on method arguments or the concrete principal can be reported as
 * {@code CONDITIONAL} instead of being evaluated against nulls.
 *
 * <h2>Semantics, cross-checked against Spring Security 6.5.11 and 7.0.9</h2>
 *
 * <ul>
 *   <li>{@code hasAuthority/hasAnyAuthority} compare names verbatim, no prefix (6.5
 *       {@code SecurityExpressionRoot.hasAnyAuthority} passes a {@code null} prefix to
 *       {@code getRoleWithDefaultPrefix}).
 *   <li>{@code hasRole/hasAnyRole} add the prefix unless the argument already starts with it (6.5
 *       {@code getRoleWithDefaultPrefix}; 7.x {@code hasRole} strips the prefix and the manager re-adds it, same
 *       result). With an empty prefix the argument is used verbatim.
 *   <li>{@code isAuthenticated()} is false for an anonymous token (both versions,
 *       {@code AuthenticationTrustResolver.isAuthenticated}: {@code authenticated && !isAnonymous}).
 *   <li>{@code hasAllAuthorities/hasAllRoles} exist only since 7.0 ({@code SecurityExpressionRoot}); on 6.5 they
 *       throw at runtime. They are evaluated only when the Spring Security on the classpath has them, otherwise they
 *       are unknown. In 7.x {@code hasAllRoles('ROLE_X')} (already prefixed) throws {@code IllegalArgumentException}
 *       ({@code AllAuthoritiesAuthorizationManager.toNamedRolesArray}) unlike {@code hasAnyRole}, so it is unknown.
 *   <li>{@code permitAll}/{@code denyAll} work as fields and as methods in both versions.
 *   <li>Boolean operators short-circuit, which is consistent with the Kleene {@code and}/{@code or} of
 *       {@code Verdict}. Evaluation errors of unknown terms (for example an exception from a bean) are not modelled.
 * </ul>
 *
 * <h2>Context reads</h2>
 *
 * A bean or static field read with no method call, such as {@code @roles.ADMIN}, {@code @config.security.admin} or
 * {@code T(com.example.Roles).ADMIN}, depends neither on the method arguments nor on the caller. It is not
 * evaluated here (that needs the application context), but it does not make the expression argument dependent: an
 * expression whose only uncertain terms are such reads, alone or compared with a literal, is
 * {@link SpelAnalysis#argumentIndependent()}, and its reads are listed in {@link SpelAnalysis#contextReads()}. A read
 * passed to an authority predicate ({@code hasRole(@roles.ADMIN)}) is also an {@link AuthorityRead}. Anything with a
 * call ({@code @bean.check()}), an argument ({@code #id}), an index or the principal stays unknown.
 */
public final class SpelAuthorizationAnalyzer {

    private static final boolean HAS_ALL_SUPPORTED = detectHasAllSupport();

    private final String rolePrefix;
    private final boolean hasAllSupported;
    private final SpelExpressionParser parser = new SpelExpressionParser();

    /** @param rolePrefix the default role prefix, usually {@code "ROLE_"}; {@code null} is treated as empty */
    public SpelAuthorizationAnalyzer(String rolePrefix) {
        this(rolePrefix, HAS_ALL_SUPPORTED);
    }

    SpelAuthorizationAnalyzer(String rolePrefix, boolean hasAllSupported) {
        this.rolePrefix = rolePrefix == null ? "" : rolePrefix;
        this.hasAllSupported = hasAllSupported;
    }

    /** Analyses an expression. Never throws: a bad expression yields an unparseable analysis. */
    public SpelAnalysis analyze(String expression) {
        String source = expression == null ? "" : expression;
        if (expression == null || source.isBlank()) {
            return SpelAnalysisImpl.unparseable(source);
        }
        try {
            SpelNode ast = ((SpelExpression) parser.parseExpression(source)).getAST();
            Context context = new Context();
            SpelAnalysisImpl.Node root = convert(ast, context);
            return new SpelAnalysisImpl(
                    source,
                    root,
                    context.authorities,
                    List.copyOf(context.terms),
                    context.hasUnknown,
                    List.copyOf(context.reads),
                    List.copyOf(context.readBeans),
                    List.copyOf(context.authorityReads));
        } catch (RuntimeException | StackOverflowError e) {
            return SpelAnalysisImpl.unparseable(source);
        }
    }

    private static final class Context {
        final Set<String> authorities = new TreeSet<>();
        final Set<String> terms = new LinkedHashSet<>();
        final Set<String> reads = new LinkedHashSet<>();
        final Set<String> readBeans = new LinkedHashSet<>();
        final Set<AuthorityRead> authorityReads = new LinkedHashSet<>();
        boolean hasUnknown;
    }

    private SpelAnalysisImpl.Node convert(SpelNode node, Context context) {
        if (node instanceof BooleanLiteral literal) {
            return new SpelAnalysisImpl.Literal(
                    Boolean.TRUE.equals(literal.getLiteralValue().getValue()));
        }
        if (node instanceof OpAnd) {
            return new SpelAnalysisImpl.And(convert(node.getChild(0), context), convert(node.getChild(1), context));
        }
        if (node instanceof OpOr) {
            return new SpelAnalysisImpl.Or(convert(node.getChild(0), context), convert(node.getChild(1), context));
        }
        if (node instanceof OperatorNot) {
            return new SpelAnalysisImpl.Not(convert(node.getChild(0), context));
        }
        if (node instanceof PropertyOrFieldReference property) {
            // Public fields of SecurityExpressionRoot: permitAll = true, denyAll = false.
            if (property.getName().equals("permitAll")) {
                return new SpelAnalysisImpl.Literal(true);
            }
            if (property.getName().equals("denyAll")) {
                return new SpelAnalysisImpl.Literal(false);
            }
        }
        if (node instanceof MethodReference method) {
            SpelAnalysisImpl.Node known = convertKnownMethod(method, context);
            if (known != null) {
                return known;
            }
        }
        if ((node instanceof OpEQ || node instanceof OpNE) && node.getChildCount() == 2) {
            Boolean literalResult = compareLiterals(node);
            if (literalResult != null) {
                return new SpelAnalysisImpl.Literal(literalResult);
            }
        }
        if (contextOnly(node)) {
            collectReads(node, context);
            return SpelAnalysisImpl.UNKNOWN; // unknown here, but not argument dependent: Spring can decide it
        }
        return unknown(node, context);
    }

    /**
     * A bean or static value read with no call: {@code @bean}, {@code @bean.a.b}, {@code T(x.Y).A}. Property and field
     * reads only; a method reference, an indexer, a variable or a projection disqualifies it.
     */
    static boolean isContextRead(SpelNode node) {
        if (node instanceof BeanReference) {
            return true;
        }
        if (!(node instanceof CompoundExpression) || node.getChildCount() < 2) {
            return false;
        }
        SpelNode head = node.getChild(0);
        if (!(head instanceof BeanReference) && !(head instanceof TypeReference)) {
            return false;
        }
        for (int i = 1; i < node.getChildCount(); i++) {
            if (!(node.getChild(i) instanceof PropertyOrFieldReference)) {
                return false;
            }
        }
        return true;
    }

    /** A context read, or a comparison between context reads and literals with at least one read. */
    private static boolean contextOnly(SpelNode node) {
        if (isContextRead(node)) {
            return true;
        }
        boolean comparison = node instanceof OpEQ
                || node instanceof OpNE
                || node instanceof OpLT
                || node instanceof OpLE
                || node instanceof OpGT
                || node instanceof OpGE;
        if (!comparison || node.getChildCount() != 2) {
            return false;
        }
        boolean read = false;
        for (int i = 0; i < 2; i++) {
            SpelNode child = node.getChild(i);
            if (isContextRead(child)) {
                read = true;
            } else if (!(child instanceof Literal)) {
                return false;
            }
        }
        return read;
    }

    private static void collectReads(SpelNode node, Context context) {
        if (isContextRead(node)) {
            addRead(node, context);
            return;
        }
        for (int i = 0; i < node.getChildCount(); i++) {
            collectReads(node.getChild(i), context);
        }
    }

    private static void addRead(SpelNode read, Context context) {
        context.reads.add(read.toStringAST());
        SpelNode head = read instanceof BeanReference ? read : read.getChild(0);
        if (head instanceof BeanReference) {
            context.readBeans.add(beanName(head));
        }
    }

    /**
     * The name of the bean a reference points to. {@code BeanReference} has no getter, but renders as {@code @name},
     * {@code @'name.with.dots'} or {@code &factory}; a factory bean reference names the factory's own bean.
     */
    private static String beanName(SpelNode reference) {
        String name = reference.toStringAST();
        if (name.startsWith("@")) {
            name = name.substring(1);
        }
        if (name.length() >= 2 && name.startsWith("'") && name.endsWith("'")) {
            name = name.substring(1, name.length() - 1);
        }
        return name.startsWith("&") ? name.substring(1) : name;
    }

    private SpelAnalysisImpl.Node unknown(SpelNode node, Context context) {
        context.hasUnknown = true;
        List<String> found = new ArrayList<>();
        collectTerms(node, found);
        if (found.isEmpty()) {
            found.add(node.toStringAST());
        }
        context.terms.addAll(found);
        return SpelAnalysisImpl.UNKNOWN;
    }

    /** Collects the atomic uncertain terms below an unknown node, masking call arguments. */
    private void collectTerms(SpelNode node, List<String> out) {
        if (node instanceof CompoundExpression
                || node instanceof MethodReference
                || node instanceof PropertyOrFieldReference
                || node instanceof VariableReference
                || node instanceof BeanReference
                || node instanceof TypeReference) {
            out.add(render(node));
            return;
        }
        for (int i = 0; i < node.getChildCount(); i++) {
            collectTerms(node.getChild(i), out);
        }
    }

    private static String render(SpelNode node) {
        if (node instanceof MethodReference method) {
            return method.getName() + (method.getChildCount() == 0 ? "()" : "(...)");
        }
        if (node instanceof CompoundExpression) {
            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < node.getChildCount(); i++) {
                String part = render(node.getChild(i));
                if (i > 0 && !part.startsWith("[")) {
                    builder.append('.');
                }
                builder.append(part);
            }
            return builder.toString();
        }
        return node.toStringAST();
    }

    /** Only two literals of the same kind are compared; anything else is left unknown. */
    private static Boolean compareLiterals(SpelNode node) {
        SpelNode left = node.getChild(0);
        SpelNode right = node.getChild(1);
        boolean sameKind = left instanceof BooleanLiteral && right instanceof BooleanLiteral
                || left instanceof StringLiteral && right instanceof StringLiteral
                || left instanceof IntLiteral && right instanceof IntLiteral
                || left instanceof LongLiteral && right instanceof LongLiteral;
        if (!sameKind) {
            return null;
        }
        boolean equal = java.util.Objects.equals(
                ((org.springframework.expression.spel.ast.Literal) left)
                        .getLiteralValue()
                        .getValue(),
                ((org.springframework.expression.spel.ast.Literal) right)
                        .getLiteralValue()
                        .getValue());
        return node instanceof OpEQ ? equal : !equal;
    }

    /** Returns null when the call is not a known predicate with arguments we can read statically. */
    private SpelAnalysisImpl.Node convertKnownMethod(MethodReference method, Context context) {
        String name = method.getName();
        int argc = method.getChildCount();
        switch (name) {
            case "permitAll", "denyAll" -> {
                return argc == 0 ? new SpelAnalysisImpl.Literal(name.equals("permitAll")) : null;
            }
            case "isAuthenticated" -> {
                return argc == 0 ? new SpelAnalysisImpl.Trust(SpelAnalysisImpl.TrustKind.AUTHENTICATED) : null;
            }
            case "isAnonymous" -> {
                return argc == 0 ? new SpelAnalysisImpl.Trust(SpelAnalysisImpl.TrustKind.ANONYMOUS) : null;
            }
            case "isFullyAuthenticated" -> {
                return argc == 0 ? new SpelAnalysisImpl.Trust(SpelAnalysisImpl.TrustKind.FULLY_AUTHENTICATED) : null;
            }
            case "isRememberMe" -> {
                return argc == 0 ? new SpelAnalysisImpl.Trust(SpelAnalysisImpl.TrustKind.REMEMBER_ME) : null;
            }
            default -> {
                // fall through to the authority predicates
            }
        }
        boolean role = name.equals("hasRole") || name.equals("hasAnyRole") || name.equals("hasAllRoles");
        boolean any = name.equals("hasRole")
                || name.equals("hasAnyRole")
                || name.equals("hasAuthority")
                || name.equals("hasAnyAuthority");
        boolean all = name.equals("hasAllRoles") || name.equals("hasAllAuthorities");
        if (!any && !all) {
            return null;
        }
        if (all && !hasAllSupported) {
            return null;
        }
        if (argc == 0 || ((name.equals("hasRole") || name.equals("hasAuthority")) && argc != 1)) {
            return null;
        }
        List<String> names = new ArrayList<>();
        List<SpelNode> reads = new ArrayList<>();
        for (int i = 0; i < argc; i++) {
            if (isContextRead(method.getChild(i))) {
                reads.add(method.getChild(i));
                continue;
            }
            if (!(method.getChild(i) instanceof StringLiteral literal)
                    || !(literal.getLiteralValue().getValue() instanceof String value)) {
                return null;
            }
            if (role && all && !rolePrefix.isEmpty() && value.startsWith(rolePrefix)) {
                return null; // 7.x throws IllegalArgumentException here
            }
            if (role
                    && any
                    && !rolePrefix.isEmpty()
                    && value.startsWith(rolePrefix)
                    && value.substring(rolePrefix.length()).startsWith(rolePrefix)) {
                // 6.5 keeps the value, 7.x strips one prefix and then fails the manager's "should not start with"
                // assert
                // (DefaultAuthorizationManagerFactory / AuthorityAuthorizationManager.hasAnyRole). Not certain.
                return null;
            }
            names.add(role ? withPrefix(value) : value);
        }
        context.authorities.addAll(names);
        if (reads.isEmpty()) {
            return new SpelAnalysisImpl.Authorities(names, all);
        }
        for (SpelNode read : reads) {
            addRead(read, context);
            context.authorityReads.add(new AuthorityRead(read.toStringAST(), role ? rolePrefix : ""));
        }
        // The literal part still decides what it can: hasAnyRole('A', @roles.B) is certain for a caller holding A.
        if (names.isEmpty()) {
            return SpelAnalysisImpl.UNKNOWN;
        }
        SpelAnalysisImpl.Node known = new SpelAnalysisImpl.Authorities(names, all);
        return all
                ? new SpelAnalysisImpl.And(known, SpelAnalysisImpl.UNKNOWN)
                : new SpelAnalysisImpl.Or(known, SpelAnalysisImpl.UNKNOWN);
    }

    /** SecurityExpressionRoot.getRoleWithDefaultPrefix (6.5) / hasRole prefix stripping (7.x). */
    private String withPrefix(String role) {
        return rolePrefix.isEmpty() || role.startsWith(rolePrefix) ? role : rolePrefix + role;
    }

    private static boolean detectHasAllSupport() {
        try {
            Class<?> root = Class.forName("org.springframework.security.access.expression.SecurityExpressionRoot");
            for (Method m : root.getMethods()) {
                if (m.getName().equals("hasAllRoles")) {
                    return true;
                }
            }
            return false;
        } catch (ReflectiveOperationException | LinkageError e) {
            return false;
        }
    }
}
