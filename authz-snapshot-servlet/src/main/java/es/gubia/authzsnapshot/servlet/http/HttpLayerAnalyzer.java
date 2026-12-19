package es.gubia.authzsnapshot.servlet.http;

import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.core.spel.SpelAnalysis;
import es.gubia.authzsnapshot.core.spel.SpelAuthorizationAnalyzer;
import es.gubia.authzsnapshot.core.spel.SubjectFacts;
import es.gubia.authzsnapshot.servlet.SyntheticAuthentications;
import es.gubia.authzsnapshot.servlet.internals.ManagerKind;
import es.gubia.authzsnapshot.servlet.internals.SecurityInternals;
import es.gubia.authzsnapshot.servlet.internals.SecurityInternalsException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * The HTTP layer (design §4.4 and §5): chain selection, black box with the real {@code AuthorizationFilter} managers and
 * white box over their rules. Every access to private fields lives in the {@code servlet.internals} package, with one
 * adapter for Security 6.5 and one for 7.x. If an adapter fails, the black box still answers and {@link #warnings()}
 * says that explanations are missing; nothing is invented.
 *
 * <h2>Wording of the explanation</h2>
 *
 * <ul>
 *   <li>{@code http c3 /api/** authenticated}: chain 3, the rule's matcher and the rule
 *       ({@link HttpRule#explanation()}). The rule is named by its matcher, not its position, so inserting a rule
 *       changes no other row's explanation. Only when two rules of one filter share a matcher is the rule number
 *       added: {@code http c3#5 /api/** permitAll}.
 *   <li>{@code http c1 no filters (web.ignoring)}: the matching chain has no filters.
 *   <li>{@code http no chain matches}: no chain matches (or there is no {@code FilterChainProxy}). Spring then lets the
 *       request through unprotected.
 *   <li>{@code http c3 no rule matches}: the chain's rules matched nothing; Spring denies such a request.
 *   <li>{@code http c3 unreadable rules}: the adapter could not read the rules of this chain; the verdicts come from the
 *       black box alone and {@link #warnings()} says so.
 *   <li>{@code http c3 no AuthorizationFilter}: the chain has filters but no {@code AuthorizationFilter} (for example the
 *       removed {@code FilterSecurityInterceptor}); every verdict is {@code REVIEW}.
 *   <li>With several {@code AuthorizationFilter}s in one chain, the parts are joined with {@code " + "}, the verdict is the
 *       conjunction, and each filter numbers its own rules from 1.
 * </ul>
 *
 * <h2>Verdict rule</h2>
 *
 * <p>For each filter, {@code ALLOW}/{@code DENY} only when the black box and the white box agree. The white box says
 * {@code CONDITIONAL} for rules that depend on more than the caller's authorities (argument or request dependent
 * expressions, IP address, custom managers), and that is reported as such. Anything else is {@code REVIEW}: a
 * disagreement, an exception, a matcher that reads headers/media type/parameters (a synthetic request cannot reproduce
 * them) or a failed matcher.
 */
public final class HttpLayerAnalyzer {

    private static final String ROLE_PREFIX = "ROLE_";

    private final ApplicationContext context;
    private final SecurityInternals injectedInternals;
    private final Set<String> warnings = Collections.synchronizedSet(new LinkedHashSet<>());
    private final Map<String, SpelAnalysis> analyses = new ConcurrentHashMap<>();
    private volatile Model model;

    public HttpLayerAnalyzer(ApplicationContext context) {
        this(context, null);
    }

    /** For tests: use a given adapter instead of the one for the Spring Security on the classpath. */
    HttpLayerAnalyzer(ApplicationContext context, SecurityInternals internals) {
        this.context = Objects.requireNonNull(context, "context");
        this.injectedInternals = internals;
    }

    /**
     * Decides the request for each subject, using {@link es.gubia.authzsnapshot.servlet.SyntheticAuthentications}
     * for the caller. The first chain whose {@code matches(request)} is true wins. With several
     * {@code AuthorizationFilter}s in the chain, all must grant. A {@code null} result counts as granted. {@code check}
     * is never called.
     */
    public HttpLayerResult evaluate(MockHttpServletRequest request, Collection<Subject> subjects) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(subjects, "subjects");
        Model m = model();
        String requestLine = request.getMethod() + " " + request.getRequestURI();

        int selected = -1;
        try {
            for (int i = 0; i < m.chains.size(); i++) {
                if (m.chains.get(i).chain.matches(request)) {
                    selected = i;
                    break;
                }
            }
        } catch (RuntimeException e) {
            warn("Chain selection failed for " + requestLine + ": " + e);
            return of(subjects, Verdict.REVIEW, "http chain selection failed", true);
        }
        if (selected < 0) {
            return of(subjects, Verdict.ALLOW, "http no chain matches", false);
        }
        ChainView chain = m.chains.get(selected);
        if (chain.chain.getFilters().isEmpty()) {
            return of(subjects, Verdict.ALLOW, "http c" + chain.number + " no filters (web.ignoring)", false);
        }
        if (chain.filters.isEmpty()) {
            warn("Chain c" + chain.number
                    + " has filters but no AuthorizationFilter: its HTTP rules cannot be evaluated.");
            return of(subjects, Verdict.REVIEW, "http c" + chain.number + " no AuthorizationFilter", true);
        }

        List<Match> matches = new ArrayList<>();
        for (FilterView filter : chain.filters) {
            matches.add(match(chain, filter, request, requestLine));
        }
        Map<Subject, Verdict> verdicts = new TreeMap<>();
        for (Subject subject : subjects) {
            verdicts.put(subject, verdictFor(chain, matches, subject, request, requestLine));
        }
        List<String> parts = new ArrayList<>();
        List<String> deciding = new ArrayList<>();
        for (Match match : matches) {
            parts.add(match.explanation);
            if (match.rule != null) {
                deciding.add(match.rule.rule.label());
            }
        }
        return HttpLayerResult.of(verdicts, "http " + String.join(" + ", parts), true, deciding);
    }

    /**
     * Every authority literal in the rules of every chain, with the role prefix applied ({@code hasRole("ADMIN")} gives
     * {@code ROLE_ADMIN}), including the literals of web expressions.
     */
    public Set<String> referencedAuthorities() {
        Set<String> authorities = new TreeSet<>();
        for (ChainView chain : model().chains) {
            for (FilterView filter : chain.filters) {
                for (RuleView rule : filter.rules()) {
                    if (rule.kind instanceof ManagerKind.Authority authority) {
                        authorities.addAll(authority.authorities());
                    } else if (rule.analysis != null) {
                        authorities.addAll(rule.analysis.referencedAuthorities());
                    }
                }
            }
        }
        return authorities;
    }

    /** Every rule of every chain, in chain order and then rule order. Feeds the dead-rule finding (AZ005) later. */
    public List<HttpRule> rules() {
        List<HttpRule> rules = new ArrayList<>();
        for (ChainView chain : model().chains) {
            for (FilterView filter : chain.filters) {
                for (RuleView rule : filter.rules()) {
                    rules.add(rule.rule);
                }
            }
        }
        return List.copyOf(rules);
    }

    /**
     * Simple class names of the filters that are not Spring's own (see {@link #isSpringFilter(String)}), in chain order,
     * without duplicates. They go to the snapshot header as "not interpreted".
     */
    public List<String> customFilters() {
        Set<String> names = new LinkedHashSet<>();
        for (ChainView chain : model().chains) {
            for (jakarta.servlet.Filter filter : chain.chain.getFilters()) {
                Class<?> type = filter.getClass();
                if (!isSpringFilter(type.getName())) {
                    String simple = type.getSimpleName();
                    names.add(
                            simple.isEmpty()
                                    ? type.getName().substring(type.getName().lastIndexOf('.') + 1)
                                    : simple);
                }
            }
        }
        return List.copyOf(names);
    }

    /**
     * Spring projects that ship servlet filters. Not the whole {@code org.springframework.} namespace: applications live
     * there too (spring-petclinic is {@code org.springframework.samples.petclinic}), and their filters must be listed.
     */
    private static final List<String> SPRING_FILTER_PACKAGES = List.of(
            "org.springframework.boot.",
            "org.springframework.cloud.",
            "org.springframework.data.",
            "org.springframework.graphql.",
            "org.springframework.http.",
            "org.springframework.security.",
            "org.springframework.session.",
            "org.springframework.web.",
            "org.springframework.ws.");

    /** Whether a filter class comes from a Spring project rather than from the application. */
    static boolean isSpringFilter(String className) {
        return SPRING_FILTER_PACKAGES.stream().anyMatch(className::startsWith);
    }

    /** Human-readable problems that did not stop the analysis, for example an adapter that could not read the rules. */
    public List<String> warnings() {
        model();
        synchronized (warnings) {
            return List.copyOf(warnings);
        }
    }

    // --- evaluation --------------------------------------------------------------------------------------------

    /** What the white box found for one filter and one request; the same for every subject. */
    private record Match(
            FilterView filter,
            RuleView rule,
            boolean unreadable,
            boolean noRule,
            boolean uncertain,
            String explanation) {}

    private Match match(ChainView chain, FilterView filter, MockHttpServletRequest request, String requestLine) {
        String prefix = "c" + chain.number;
        if (filter.failure != null) {
            return new Match(filter, null, true, false, false, prefix + " unreadable rules");
        }
        boolean uncertain = false;
        for (RuleView rule : filter.rules) {
            if (rule.contentDependent) {
                uncertain = true;
            }
            boolean matched;
            try {
                matched = rule.matcher.matches(request);
            } catch (RuntimeException e) {
                warn("Matcher '" + rule.rule.matcher() + "' of " + rule.rule.label() + " failed for " + requestLine
                        + ": " + e);
                return new Match(filter, rule, false, false, true, rule.rule.explanation());
            }
            if (matched) {
                if (uncertain) {
                    warn("A matcher of chain c" + chain.number + " reads headers, parameters, media type or the "
                            + "address, which a synthetic request cannot reproduce: " + requestLine + " needs review.");
                }
                return new Match(filter, rule, false, false, uncertain, rule.rule.explanation());
            }
        }
        if (uncertain) {
            warn("A matcher of chain c" + chain.number
                    + " reads headers, parameters, media type or the address, which a "
                    + "synthetic request cannot reproduce: " + requestLine + " needs review.");
        }
        return new Match(filter, null, false, true, uncertain, prefix + " no rule matches");
    }

    private Verdict verdictFor(
            ChainView chain, List<Match> matches, Subject subject, MockHttpServletRequest request, String requestLine) {
        Authentication authentication;
        try {
            authentication = SyntheticAuthentications.forSubject(subject);
        } catch (RuntimeException e) {
            warn("No synthetic caller for subject " + subject.name() + ": " + e.getMessage());
            return Verdict.REVIEW;
        }
        Verdict combined = Verdict.ALLOW;
        for (Match match : matches) {
            combined = combined.and(filterVerdict(chain, match, subject, authentication, request, requestLine));
        }
        return combined;
    }

    private Verdict filterVerdict(
            ChainView chain,
            Match match,
            Subject subject,
            Authentication authentication,
            MockHttpServletRequest request,
            String requestLine) {
        Verdict black = blackBox(chain, match.filter.filter, authentication, request, subject, requestLine);
        if (black == Verdict.REVIEW) {
            return Verdict.REVIEW;
        }
        if (match.uncertain) {
            return Verdict.REVIEW;
        }
        if (match.unreadable || (match.rule != null && match.rule.kind == null)) {
            return black; // the adapter could not read this rule: the black box answers alone, warned about at build
        }
        Verdict white = match.rule == null ? Verdict.DENY : whiteBox(match.rule, authentication);
        if (white == Verdict.CONDITIONAL || white == Verdict.REVIEW) {
            return white;
        }
        if (white != black) {
            warn("Black box and white box disagree on " + requestLine + " for " + subject.name() + " in "
                    + match.explanation + ": Spring says " + black.symbol() + ", reading the rule says "
                    + white.symbol()
                    + ". Reported as needs review; this is a bug in authz-snapshot.");
            return Verdict.REVIEW;
        }
        return white;
    }

    /** The truth: the real manager of the real chain, asked with the synthetic caller. Never {@code check}. */
    private Verdict blackBox(
            ChainView chain,
            AuthorizationFilter filter,
            Authentication authentication,
            MockHttpServletRequest request,
            Subject subject,
            String requestLine) {
        try {
            AuthorizationResult result = filter.getAuthorizationManager().authorize(() -> authentication, request);
            return result == null || result.isGranted() ? Verdict.ALLOW : Verdict.DENY;
        } catch (RuntimeException e) {
            warn("The authorization manager of chain c" + chain.number + " threw for " + requestLine + " as "
                    + subject.name() + ": " + e);
            return Verdict.REVIEW;
        }
    }

    private Verdict whiteBox(RuleView rule, Authentication authentication) {
        boolean anonymous = authentication instanceof AnonymousAuthenticationToken;
        boolean authenticated = authentication.isAuthenticated() && !anonymous;
        ManagerKind kind = rule.kind;
        if (kind instanceof ManagerKind.SingleResult single) {
            return single.granted() ? Verdict.ALLOW : Verdict.DENY;
        }
        if (kind instanceof ManagerKind.Authenticated a) {
            return switch (a.strategy()) {
                case AUTHENTICATED, FULLY_AUTHENTICATED -> authenticated ? Verdict.ALLOW : Verdict.DENY;
                case ANONYMOUS -> anonymous ? Verdict.ALLOW : Verdict.DENY;
                // The synthetic callers are never remember-me.
                case REMEMBER_ME -> Verdict.DENY;
            };
        }
        if (kind instanceof ManagerKind.Authority authority) {
            Set<String> held = expand(authentication, authority.roleHierarchy());
            boolean granted = authority.all()
                    ? held.containsAll(authority.authorities())
                    : authority.authorities().stream().anyMatch(held::contains);
            return granted ? Verdict.ALLOW : Verdict.DENY;
        }
        if (kind instanceof ManagerKind.WebExpression expression) {
            Set<String> held = expand(authentication, expression.roleHierarchy());
            if (anonymous) {
                return rule.analysis.evaluate(SubjectFacts.anonymousCallerWith(held));
            }
            return authenticated ? rule.analysis.evaluate(SubjectFacts.authenticatedWith(held)) : Verdict.REVIEW;
        }
        // IpAddress, lambdas, composites and the application's own managers depend on more than the authorities.
        return Verdict.CONDITIONAL;
    }

    private static Set<String> expand(Authentication authentication, RoleHierarchy hierarchy) {
        Collection<? extends GrantedAuthority> granted = hierarchy == null
                ? authentication.getAuthorities()
                : hierarchy.getReachableGrantedAuthorities(authentication.getAuthorities());
        Set<String> names = new TreeSet<>();
        for (GrantedAuthority authority : granted) {
            if (authority.getAuthority() != null) {
                names.add(authority.getAuthority());
            }
        }
        return names;
    }

    private static HttpLayerResult of(
            Collection<Subject> subjects, Verdict verdict, String explanation, boolean secured) {
        Map<Subject, Verdict> verdicts = new TreeMap<>();
        for (Subject subject : subjects) {
            verdicts.put(subject, verdict);
        }
        return HttpLayerResult.of(verdicts, explanation, secured);
    }

    private void warn(String message) {
        warnings.add(message);
    }

    // --- the model of the chains, built once ---------------------------------------------------------------------

    private record RuleView(
            HttpRule rule, RequestMatcher matcher, boolean contentDependent, ManagerKind kind, SpelAnalysis analysis) {}

    /** The rules of one {@code AuthorizationFilter}; {@code failure} is set (and rules empty) if unreadable. */
    private record FilterView(AuthorizationFilter filter, List<RuleView> rules, String failure) {}

    private record ChainView(int number, SecurityFilterChain chain, List<FilterView> filters) {}

    private record Model(List<ChainView> chains) {}

    private Model model() {
        Model built = model;
        if (built == null) {
            synchronized (this) {
                built = model;
                if (built == null) {
                    built = buildModel();
                    model = built;
                }
            }
        }
        return built;
    }

    private Model buildModel() {
        Map<String, FilterChainProxy> proxies = context.getBeansOfType(FilterChainProxy.class);
        if (proxies.isEmpty()) {
            warn("There is no FilterChainProxy in the application context: no HTTP security is in place.");
            return new Model(List.of());
        }
        if (proxies.size() > 1) {
            warn("There are " + proxies.size() + " FilterChainProxy beans; only the first one is analysed.");
        }
        FilterChainProxy proxy = proxies.values().iterator().next();

        SecurityInternals internals = injectedInternals;
        String adapterProblem = null;
        if (internals == null) {
            try {
                internals = SecurityInternals.forRuntime();
            } catch (RuntimeException e) {
                adapterProblem = e.getMessage();
            }
        }

        List<ChainView> chains = new ArrayList<>();
        int number = 0;
        for (SecurityFilterChain chain : proxy.getFilterChains()) {
            number++;
            List<FilterView> filters = new ArrayList<>();
            for (jakarta.servlet.Filter filter : chain.getFilters()) {
                if (filter instanceof AuthorizationFilter authorizationFilter) {
                    filters.add(readFilter(number, authorizationFilter, internals, adapterProblem));
                }
            }
            if (filters.size() > 1) {
                warn("Chain c" + number + " has " + filters.size()
                        + " AuthorizationFilters; each numbers its rules from 1.");
            }
            chains.add(new ChainView(number, chain, List.copyOf(filters)));
        }
        return new Model(List.copyOf(chains));
    }

    private FilterView readFilter(
            int chain, AuthorizationFilter filter, SecurityInternals internals, String adapterProblem) {
        if (internals == null) {
            return unreadable(chain, "no adapter for this Spring Security (" + adapterProblem + ")", filter);
        }
        try {
            AuthorizationManager<?> manager = internals.unwrap(filter.getAuthorizationManager());
            List<SecurityInternals.Mapping> mappings = manager instanceof RequestMatcherDelegatingAuthorizationManager
                    ? internals.mappings(manager)
                    : List.of(new SecurityInternals.Mapping(AnyRequestMatcher.INSTANCE, manager));
            List<RuleView> rules = new ArrayList<>();
            int index = 0;
            for (SecurityInternals.Mapping mapping : mappings) {
                index++;
                rules.add(readRule(chain, index, mapping, internals));
            }
            return new FilterView(filter, markSharedMatchers(rules), null);
        } catch (SecurityInternalsException e) {
            return unreadable(chain, e.getMessage(), filter);
        }
    }

    /**
     * Marks the rules whose matcher text another rule of the same filter also has, so that only they carry the rule
     * number in their {@link HttpRule#reference()}.
     */
    private static List<RuleView> markSharedMatchers(List<RuleView> rules) {
        Map<String, Integer> counts = new HashMap<>();
        for (RuleView rule : rules) {
            counts.merge(rule.rule.matcherText(), 1, Integer::sum);
        }
        List<RuleView> marked = new ArrayList<>();
        for (RuleView rule : rules) {
            if (counts.get(rule.rule.matcherText()) > 1) {
                HttpRule shared = rule.rule.withSharedMatcher();
                rule = new RuleView(shared, rule.matcher, rule.contentDependent, rule.kind, rule.analysis);
            }
            marked.add(rule);
        }
        return List.copyOf(marked);
    }

    private FilterView unreadable(int chain, String reason, AuthorizationFilter filter) {
        warn("authz-snapshot cannot read the authorization rules of chain c" + chain + " with this Spring Security ("
                + reason + "). The verdicts still come from Spring's own managers and remain reliable, but their "
                + "explanations have no rule detail.");
        return new FilterView(filter, List.of(), reason);
    }

    private RuleView readRule(int chain, int index, SecurityInternals.Mapping mapping, SecurityInternals internals) {
        String matcher;
        boolean contentDependent;
        try {
            matcher = internals.describe(mapping.matcher());
            contentDependent = internals.dependsOnRequestContent(mapping.matcher());
        } catch (RuntimeException e) {
            matcher = mapping.matcher().toString();
            contentDependent = true;
        }
        try {
            ManagerKind kind = internals.classify(mapping.manager());
            SpelAnalysis analysis = null;
            if (kind instanceof ManagerKind.WebExpression expression) {
                analysis = analysis(expression.expression(), expression.rolePrefix());
            }
            return new RuleView(
                    new HttpRule(chain, index, matcher, render(kind, analysis)),
                    mapping.matcher(),
                    contentDependent,
                    kind,
                    analysis);
        } catch (SecurityInternalsException e) {
            warn("authz-snapshot cannot read rule c" + chain + "#" + index + " (" + matcher + ") with this Spring "
                    + "Security (" + e.getMessage() + "). Its verdicts come from the black box alone.");
            return new RuleView(
                    new HttpRule(chain, index, matcher, "unreadable"), mapping.matcher(), contentDependent, null, null);
        }
    }

    private SpelAnalysis analysis(String expression, String prefix) {
        String key = (prefix == null ? ROLE_PREFIX : prefix) + "\u0000" + expression;
        return analyses.computeIfAbsent(key, k -> new SpelAuthorizationAnalyzer(prefix).analyze(expression));
    }

    private static String render(ManagerKind kind, SpelAnalysis analysis) {
        if (kind instanceof ManagerKind.SingleResult single) {
            return single.granted() ? "permitAll" : "denyAll";
        }
        if (kind instanceof ManagerKind.Authenticated a) {
            return switch (a.strategy()) {
                case AUTHENTICATED -> "authenticated";
                case FULLY_AUTHENTICATED -> "fullyAuthenticated";
                case REMEMBER_ME -> "rememberMe";
                case ANONYMOUS -> "anonymous";
            };
        }
        if (kind instanceof ManagerKind.Authority authority) {
            return (authority.all() ? "hasAllAuthorities(" : "hasAnyAuthority(")
                    + String.join(", ", new TreeSet<>(authority.authorities())) + ")";
        }
        if (kind instanceof ManagerKind.WebExpression) {
            return "expr(" + analysis.describe() + ")";
        }
        if (kind instanceof ManagerKind.IpAddress) {
            return "custom(IpAddressAuthorizationManager)";
        }
        return "custom(" + ((ManagerKind.Custom) kind).name() + ")";
    }
}
