package es.gubia.authzsnapshot.servlet.method;

import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.core.spel.AuthorityRead;
import es.gubia.authzsnapshot.core.spel.SpelAnalysis;
import es.gubia.authzsnapshot.core.spel.SpelAuthorizationAnalyzer;
import es.gubia.authzsnapshot.core.spel.SubjectFacts;
import es.gubia.authzsnapshot.servlet.SyntheticAuthentications;
import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.ApplicationContext;
import org.springframework.core.annotation.AnnotationConfigurationException;
import org.springframework.core.annotation.AnnotationUtils;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PostFilter;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.access.prepost.PreFilter;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.method.AuthorizationAdvisor;
import org.springframework.security.authorization.method.AuthorizationInterceptorsOrder;
import org.springframework.security.authorization.method.HandleAuthorizationDenied;
import org.springframework.security.config.core.GrantedAuthorityDefaults;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AnnotationTemplateExpressionDefaults;
import org.springframework.security.core.annotation.SecurityAnnotationScanner;
import org.springframework.security.core.annotation.SecurityAnnotationScanners;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.util.SimpleMethodInvocation;
import org.springframework.util.ClassUtils;
import org.springframework.web.method.HandlerMethod;

/**
 * Method security (design §4.5): {@code @PreAuthorize}, {@code @PostAuthorize}, {@code @Secured} and
 * {@code @RolesAllowed}, found with Spring's own {@code SecurityAnnotationScanners} (method, class, interfaces,
 * meta-annotations).
 *
 * <ul>
 *   <li>Rules whose SpEL only uses known terms and context reads ({@code hasRole(@roles.ADMIN)}), plus {@code @Secured}
 *       and {@code @RolesAllowed}: black box with the real
 *       {@code AuthorizationAdvisor} of the context and a {@code SimpleMethodInvocation} on the context bean (the proxy,
 *       never {@code null}) whose {@code proceed()} throws. Reaching {@code proceed} is ALLOW, an
 *       {@code AccessDeniedException} is DENY, anything else is REVIEW.
 *   <li>Rules with an unknown term: the core three-valued evaluator, with the subject's authorities expanded through the
 *       context's {@code RoleHierarchy} when there is one.
 *   <li>Context reads are read once from the context first ({@link ContextReader}). If one cannot be read, or reads a
 *       Mockito mock, the rule is REVIEW and {@link #warnings()} says which read and why: Spring would decide with a
 *       value that is not the application's.
 *   <li>{@code @PostAuthorize}: CONDITIONAL for every subject.
 *   <li>Conflicting annotations: REVIEW for every subject.
 * </ul>
 *
 * <h2>Decisions that go beyond the contract</h2>
 *
 * <ul>
 *   <li>{@link #evaluate} is empty when the context has no method security at all: Spring ignores the annotations, so
 *       the cell is the HTTP result (finding AZ004 reports the ignored annotations).
 *   <li>An annotation whose kind has no matching advisor in a context that does have method security (for example
 *       {@code @Secured} without {@code securedEnabled}) is ignored by Spring too. It is REVIEW, not a guessed
 *       {@code ALLOW}, so that nobody reads a missing protection as an open endpoint by accident.
 *   <li>Several annotation kinds on one method are all enforced by Spring, each by its own interceptor. The verdict is
 *       their {@link Verdict#and} and the explanation joins them with {@code " + "}.
 *   <li>{@code @PreFilter}/{@code @PostFilter} never deny: they only appear in the explanation.
 *       {@code @HandleAuthorizationDenied} turns a denial into a masked result, so a DENY under it is reported as
 *       REVIEW.
 *   <li>Where an annotation came from is rendered {@code via @Meta}, then {@code on class} or
 *       {@code on interface <Name>}, in that order when both apply.
 *   <li>Several {@code RoleHierarchy} or {@code GrantedAuthorityDefaults} beans: REVIEW for every subject.
 * </ul>
 */
public final class MethodLayerAnalyzer {

    private static final String DEFAULT_ROLE_PREFIX = "ROLE_";
    private static final String ROLES_ALLOWED_CLASS = "jakarta.annotation.security.RolesAllowed";
    private static final String DENY_ALL_CLASS = "jakarta.annotation.security.DenyAll";
    private static final String PERMIT_ALL_CLASS = "jakarta.annotation.security.PermitAll";
    private static final String LEGACY_INTERCEPTOR =
            "org.springframework.security.access.intercept.aopalliance.MethodSecurityInterceptor";

    /** The advisors that only observe or transform values: never an access decision, never run by the black box. */
    private static final Set<Integer> SKIPPED_ORDERS = Set.of(
            AuthorizationInterceptorsOrder.PRE_FILTER.getOrder(),
            AuthorizationInterceptorsOrder.SECURE_RESULT.getOrder(),
            AuthorizationInterceptorsOrder.POST_AUTHORIZE.getOrder(),
            AuthorizationInterceptorsOrder.POST_FILTER.getOrder());

    /** Annotation kinds in the order Spring's interceptors run. */
    private enum Kind {
        PRE_FILTER("PreFilter", AuthorizationInterceptorsOrder.PRE_FILTER),
        PRE_AUTHORIZE("PreAuthorize", AuthorizationInterceptorsOrder.PRE_AUTHORIZE),
        SECURED("Secured", AuthorizationInterceptorsOrder.SECURED),
        ROLES_ALLOWED("RolesAllowed", AuthorizationInterceptorsOrder.JSR250),
        DENY_ALL("DenyAll", AuthorizationInterceptorsOrder.JSR250),
        PERMIT_ALL("PermitAll", AuthorizationInterceptorsOrder.JSR250),
        POST_AUTHORIZE("PostAuthorize", AuthorizationInterceptorsOrder.POST_AUTHORIZE),
        POST_FILTER("PostFilter", AuthorizationInterceptorsOrder.POST_FILTER),
        HANDLE_DENIED("HandleAuthorizationDenied", null);

        final String simpleName;
        final AuthorizationInterceptorsOrder interceptor;

        Kind(String simpleName, AuthorizationInterceptorsOrder interceptor) {
            this.simpleName = simpleName;
            this.interceptor = interceptor;
        }

        Class<? extends Annotation> type(ClassLoader loader) {
            return switch (this) {
                case PRE_FILTER -> PreFilter.class;
                case PRE_AUTHORIZE -> PreAuthorize.class;
                case SECURED -> Secured.class;
                case POST_AUTHORIZE -> PostAuthorize.class;
                case POST_FILTER -> PostFilter.class;
                case HANDLE_DENIED -> HandleAuthorizationDenied.class;
                case ROLES_ALLOWED -> load(ROLES_ALLOWED_CLASS, loader);
                case DENY_ALL -> load(DENY_ALL_CLASS, loader);
                case PERMIT_ALL -> load(PERMIT_ALL_CLASS, loader);
            };
        }

        /** Whether Spring needs an interceptor of this kind to enforce the annotation. */
        boolean decides() {
            return this == PRE_AUTHORIZE
                    || this == SECURED
                    || this == ROLES_ALLOWED
                    || this == DENY_ALL
                    || this == PERMIT_ALL
                    || this == POST_AUTHORIZE;
        }
    }

    /** One annotation kind found on a handler, with the text that explains it. */
    private record Found(Kind kind, Annotation annotation, String origin) {

        String render() {
            String arguments = switch (kind) {
                case PRE_FILTER, PRE_AUTHORIZE, POST_AUTHORIZE, POST_FILTER ->
                    "(" + normalize((String) AnnotationUtils.getValue(annotation)) + ")";
                case SECURED, ROLES_ALLOWED -> "(" + String.join(", ", values(annotation)) + ")";
                case DENY_ALL, PERMIT_ALL, HANDLE_DENIED -> "";
            };
            return "@" + kind.simpleName + arguments + origin;
        }
    }

    private final ApplicationContext context;
    private final ClassLoader classLoader;
    private final ContextReader reader;
    private final Set<String> warnings = Collections.synchronizedSet(new LinkedHashSet<>());

    public MethodLayerAnalyzer(ApplicationContext context) {
        this.context = Objects.requireNonNull(context, "context");
        ClassLoader loader = context.getClassLoader();
        this.classLoader = loader != null ? loader : MethodLayerAnalyzer.class.getClassLoader();
        this.reader = new ContextReader(context, classLoader);
    }

    /** Human-readable problems that did not stop the analysis, for example a bean read that hit a mock. */
    public List<String> warnings() {
        synchronized (warnings) {
            return List.copyOf(warnings);
        }
    }

    /**
     * Whether the handler carries any method security annotation that Spring would read, whether or not method security
     * is enabled. A conflict counts as annotated. Feeds AZ004 (annotations ignored because method security is off).
     */
    public boolean hasSecurityAnnotations(HandlerMethod handler) {
        Objects.requireNonNull(handler, "handler");
        Class<?> targetClass = ClassUtils.getUserClass(handler.getBeanType());
        Method method = AopUtils.getMostSpecificMethod(handler.getMethod(), targetClass);
        try {
            return !scan(method, targetClass).isEmpty();
        } catch (RuntimeException e) {
            return true;
        }
    }

    /**
     * Empty when the handler carries no security annotation, or when the context has no method security at all (Spring
     * then ignores the annotations).
     */
    public Optional<MethodLayerResult> evaluate(HandlerMethod handler, Collection<Subject> subjects) {
        Objects.requireNonNull(handler, "handler");
        Objects.requireNonNull(subjects, "subjects");
        if (!methodSecurityEnabled()) {
            return Optional.empty();
        }
        Class<?> targetClass = ClassUtils.getUserClass(handler.getBeanType());
        Method method = AopUtils.getMostSpecificMethod(handler.getMethod(), targetClass);

        List<Found> found;
        try {
            found = scan(method, targetClass);
        } catch (RuntimeException e) {
            String name = e instanceof AnnotationConfigurationException ? "conflicting annotations" : "unreadable";
            return Optional.of(allSubjects(subjects, Verdict.REVIEW, "@" + conflictedKind(e) + "(" + name + ")"));
        }

        List<AuthorizationAdvisor> matching = matchingAdvisors(method, targetClass);
        List<String> parts = new ArrayList<>();
        for (Found item : found) {
            parts.add(item.render());
        }
        // An advisor of a deciding kind that matches while the scanner found nothing of that kind: we cannot explain
        // it.
        Set<Kind> unresolved = new LinkedHashSet<>();
        for (Kind kind : List.of(Kind.PRE_AUTHORIZE, Kind.SECURED, Kind.ROLES_ALLOWED, Kind.POST_AUTHORIZE)) {
            boolean present = found.stream().anyMatch(f -> f.kind() == kind);
            boolean sameInterceptorPresent = found.stream()
                    .anyMatch(f ->
                            f.kind().interceptor == kind.interceptor && f.kind().decides());
            if (!present && !sameInterceptorPresent && hasOrder(matching, kind.interceptor.getOrder())) {
                unresolved.add(kind);
                parts.add("@" + kind.simpleName + "(unresolved)");
            }
        }
        boolean hasCustomAdvisor = matching.stream().anyMatch(a -> !isKnownOrder(a.getOrder()));
        if (found.isEmpty() && unresolved.isEmpty()) {
            if (!hasCustomAdvisor) {
                return Optional.empty();
            }
            // A custom advisor guards a handler without a standard annotation. It is run, but cannot be explained.
            parts.add("@custom-advisor");
        }
        String explanation = String.join(" + ", parts);

        Config config;
        try {
            config = config();
        } catch (IllegalStateException e) {
            return Optional.of(allSubjects(subjects, Verdict.REVIEW, explanation));
        }
        Object bean;
        try {
            bean = contextBean(handler);
        } catch (RuntimeException e) {
            return Optional.of(allSubjects(subjects, Verdict.REVIEW, explanation));
        }

        Plan plan = plan(found, unresolved, matching, config);
        Map<Subject, Verdict> verdicts = new LinkedHashMap<>();
        for (Subject subject : subjects) {
            verdicts.put(subject, decide(subject, plan, bean, method, config));
        }
        return Optional.of(MethodLayerResult.of(verdicts, explanation));
    }

    /**
     * Authority literals of the annotations on these handlers, with the role prefix applied: SpEL
     * ({@code hasRole('X')} gives {@code ROLE_X}), {@code @Secured} as written, {@code @RolesAllowed} with the prefix.
     * Authorities named through a context read ({@code hasRole(@roles.ADMIN)}) are read from the context; a read that
     * fails adds no authority and a warning. Handlers whose annotations conflict are skipped: the cell is REVIEW anyway.
     */
    public Set<String> referencedAuthorities(Collection<HandlerMethod> handlers) {
        Objects.requireNonNull(handlers, "handlers");
        String prefix;
        try {
            prefix = config().rolePrefix();
        } catch (IllegalStateException e) {
            prefix = DEFAULT_ROLE_PREFIX;
        }
        SpelAuthorizationAnalyzer spel = new SpelAuthorizationAnalyzer(prefix);
        Set<String> authorities = new TreeSet<>();
        for (HandlerMethod handler : handlers) {
            Class<?> targetClass = ClassUtils.getUserClass(handler.getBeanType());
            Method method = AopUtils.getMostSpecificMethod(handler.getMethod(), targetClass);
            List<Found> found;
            try {
                found = scan(method, targetClass);
            } catch (RuntimeException e) {
                continue;
            }
            for (Found item : found) {
                switch (item.kind()) {
                    case PRE_AUTHORIZE, POST_AUTHORIZE -> {
                        SpelAnalysis analysis = spel.analyze((String) AnnotationUtils.getValue(item.annotation()));
                        authorities.addAll(analysis.referencedAuthorities());
                        for (AuthorityRead read : analysis.authorityReads()) {
                            authorities.addAll(readAuthorities(read));
                        }
                    }
                    case SECURED -> {
                        for (String value : values(item.annotation())) {
                            if (!value.startsWith("IS_AUTHENTICATED_")) {
                                authorities.add(value);
                            }
                        }
                    }
                    case ROLES_ALLOWED -> {
                        for (String value : values(item.annotation())) {
                            authorities.add(prefix.isEmpty() || value.startsWith(prefix) ? value : prefix + value);
                        }
                    }
                    default -> {
                        // filters, @PermitAll, @DenyAll and the denial handler name no authority
                    }
                }
            }
        }
        return authorities;
    }

    /**
     * Whether the context has any method security interceptor. Annotations without it are ignored by Spring, which is
     * finding AZ004.
     */
    public boolean methodSecurityEnabled() {
        if (!advisors().isEmpty()) {
            return true;
        }
        if (ClassUtils.isPresent(LEGACY_INTERCEPTOR, classLoader)) {
            Class<?> legacy = ClassUtils.resolveClassName(LEGACY_INTERCEPTOR, classLoader);
            return !context.getBeansOfType(legacy).isEmpty();
        }
        return false;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Planning and deciding
    // ---------------------------------------------------------------------------------------------------------------

    /** What has to be asked of the context, independent of the subject. */
    private record Plan(
            List<AuthorizationAdvisor> blackBox,
            List<SpelAnalysis> evaluated,
            boolean conditional,
            boolean review,
            boolean denialHandled) {}

    private Plan plan(List<Found> found, Set<Kind> unresolved, List<AuthorizationAdvisor> matching, Config config) {
        SpelAuthorizationAnalyzer spel = new SpelAuthorizationAnalyzer(config.rolePrefix());
        Set<Integer> blackBoxOrders = new LinkedHashSet<>();
        List<SpelAnalysis> evaluated = new ArrayList<>();
        boolean conditional = false;
        boolean review = !unresolved.isEmpty();
        boolean denialHandled = false;
        for (Found item : found) {
            Kind kind = item.kind();
            if (kind == Kind.HANDLE_DENIED) {
                denialHandled = true;
            }
            if (kind.decides() && !hasOrder(matching, kind.interceptor.getOrder())) {
                review = true; // Spring ignores this annotation: the interceptor of its kind is not enabled
                continue;
            }
            switch (kind) {
                case PRE_AUTHORIZE -> {
                    SpelAnalysis analysis = spel.analyze((String) AnnotationUtils.getValue(item.annotation()));
                    if (!analysis.parseable()) {
                        review = true;
                    } else if (analysis.argumentIndependent()) {
                        if (readable(analysis)) {
                            blackBoxOrders.add(kind.interceptor.getOrder());
                        } else {
                            review = true; // Spring would decide with a value that is not the application's
                        }
                    } else {
                        evaluated.add(analysis);
                    }
                }
                case SECURED, ROLES_ALLOWED, DENY_ALL, PERMIT_ALL -> blackBoxOrders.add(kind.interceptor.getOrder());
                case POST_AUTHORIZE -> conditional = true;
                default -> {
                    // filters never deny
                }
            }
        }
        List<AuthorizationAdvisor> blackBox = new ArrayList<>();
        for (AuthorizationAdvisor advisor : matching) {
            int order = advisor.getOrder();
            if (blackBoxOrders.contains(order) || !isKnownOrder(order)) {
                blackBox.add(advisor);
            }
        }
        return new Plan(blackBox, evaluated, conditional, review, denialHandled);
    }

    /** Whether every context read of the rule has a real value; warns about the first one that has not. */
    private boolean readable(SpelAnalysis analysis) {
        for (String read : analysis.contextReads()) {
            ContextReader.Outcome outcome = reader.read(read);
            if (!outcome.readable()) {
                warnUnreadable(outcome);
                return false;
            }
        }
        return true;
    }

    private Set<String> readAuthorities(AuthorityRead read) {
        ContextReader.Outcome outcome = reader.read(read.expression());
        if (!outcome.readable()) {
            warnUnreadable(outcome);
            return Set.of();
        }
        Optional<Set<String>> names = read.authorities(outcome.value());
        if (names.isEmpty()) {
            warnings.add("No subject from `" + read.expression() + "`: it is a "
                    + outcome.value().getClass().getName() + ", not a String, String[] or collection of String.");
            return Set.of();
        }
        return names.get();
    }

    /** One message per read, whether discovery or a rule hit it first. */
    private void warnUnreadable(ContextReader.Outcome outcome) {
        warnings.add(outcome.problem() + " Rules that read it are needs review (!) and it adds no subject.");
    }

    private Verdict decide(Subject subject, Plan plan, Object bean, Method method, Config config) {
        Authentication authentication;
        try {
            authentication = SyntheticAuthentications.forSubject(subject);
        } catch (RuntimeException e) {
            return Verdict.REVIEW; // for example a custom subject
        }
        Verdict verdict = Verdict.ALLOW;
        if (plan.review()) {
            verdict = verdict.and(Verdict.REVIEW);
        }
        if (plan.conditional()) {
            verdict = verdict.and(Verdict.CONDITIONAL);
        }
        if (!plan.evaluated().isEmpty()) {
            SubjectFacts facts = facts(authentication, config.roleHierarchy());
            for (SpelAnalysis analysis : plan.evaluated()) {
                verdict = verdict.and(analysis.evaluate(facts));
            }
        }
        if (!plan.blackBox().isEmpty()) {
            verdict = verdict.and(blackBox(plan.blackBox(), bean, method, authentication));
        }
        if (plan.denialHandled() && verdict == Verdict.DENY) {
            return Verdict.REVIEW;
        }
        return verdict;
    }

    private static SubjectFacts facts(Authentication authentication, RoleHierarchy hierarchy) {
        Collection<? extends GrantedAuthority> granted = authentication.getAuthorities();
        if (hierarchy != null) {
            granted = hierarchy.getReachableGrantedAuthorities(granted);
        }
        Set<String> names = new TreeSet<>();
        for (GrantedAuthority authority : granted) {
            names.add(authority.getAuthority());
        }
        return authentication instanceof AnonymousAuthenticationToken
                ? SubjectFacts.anonymousCallerWith(names)
                : SubjectFacts.authenticatedWith(names);
    }

    /** Runs the real advisors in order. The first one that does not let the call through decides. */
    private Verdict blackBox(
            List<AuthorizationAdvisor> advisors, Object bean, Method method, Authentication authentication) {
        List<SecurityContextHolderStrategy> strategies = strategies();
        List<SecurityContext> previous = new ArrayList<>();
        for (SecurityContextHolderStrategy strategy : strategies) {
            previous.add(strategy.getContext());
            strategy.setContext(new SecurityContextImpl(authentication));
        }
        try {
            for (AuthorizationAdvisor advisor : advisors) {
                MethodInvocation invocation = new ProbeInvocation(bean, method, new Object[method.getParameterCount()]);
                try {
                    advisor.invoke(invocation);
                    return Verdict.REVIEW; // returned without reaching proceed: a denial was handled, or a surprise
                } catch (ProceedReached reached) {
                    // this advisor grants
                } catch (AccessDeniedException denied) { // AuthorizationDeniedException is a subclass
                    return Verdict.DENY;
                } catch (VirtualMachineError fatal) {
                    throw fatal;
                } catch (Throwable other) {
                    return Verdict.REVIEW;
                }
            }
            return Verdict.ALLOW;
        } finally {
            for (int i = 0; i < strategies.size(); i++) {
                strategies.get(i).setContext(previous.get(i));
            }
        }
    }

    /** The strategy the advisors read the caller from: the context's own bean when there is one, plus the global. */
    private List<SecurityContextHolderStrategy> strategies() {
        List<SecurityContextHolderStrategy> strategies = new ArrayList<>();
        strategies.add(SecurityContextHolder.getContextHolderStrategy());
        SecurityContextHolderStrategy bean =
                context.getBeanProvider(SecurityContextHolderStrategy.class).getIfUnique();
        if (bean != null && bean != strategies.get(0)) {
            strategies.add(bean);
        }
        return strategies;
    }

    /** {@code proceed()} throws this marker, so reaching it cannot be confused with any other failure. */
    private static final class ProceedReached extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ProceedReached() {
            super("method security granted: the invocation reached proceed()", null, false, false);
        }
    }

    private static final class ProbeInvocation extends SimpleMethodInvocation {

        ProbeInvocation(Object target, Method method, Object[] arguments) {
            super(target, method, arguments);
        }

        @Override
        public Object proceed() {
            throw new ProceedReached();
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Context lookups
    // ---------------------------------------------------------------------------------------------------------------

    private record Config(String rolePrefix, RoleHierarchy roleHierarchy) {}

    /** @throws IllegalStateException when there are several candidates and Spring itself would not pick one */
    private Config config() {
        GrantedAuthorityDefaults defaults = unique(GrantedAuthorityDefaults.class);
        RoleHierarchy hierarchy = unique(RoleHierarchy.class);
        String prefix = defaults != null ? defaults.getRolePrefix() : DEFAULT_ROLE_PREFIX;
        return new Config(prefix, hierarchy);
    }

    private <T> T unique(Class<T> type) {
        ObjectProvider<T> provider = context.getBeanProvider(type);
        List<T> all = provider.stream().toList();
        if (all.size() > 1) {
            throw new IllegalStateException("Several " + type.getSimpleName() + " beans");
        }
        return all.isEmpty() ? null : all.get(0);
    }

    private Object contextBean(HandlerMethod handler) {
        Object bean = handler.getBean();
        return bean instanceof String name ? context.getBean(name) : bean;
    }

    private List<AuthorizationAdvisor> advisors() {
        List<AuthorizationAdvisor> advisors = new ArrayList<>(
                context.getBeansOfType(AuthorizationAdvisor.class).values());
        advisors.sort(Comparator.comparingInt(AuthorizationAdvisor::getOrder));
        return advisors;
    }

    private List<AuthorizationAdvisor> matchingAdvisors(Method method, Class<?> targetClass) {
        List<AuthorizationAdvisor> matching = new ArrayList<>();
        for (AuthorizationAdvisor advisor : advisors()) {
            if (advisor.getPointcut().getClassFilter().matches(targetClass)
                    && advisor.getPointcut().getMethodMatcher().matches(method, targetClass)) {
                matching.add(advisor);
            }
        }
        return matching;
    }

    private static boolean hasOrder(List<AuthorizationAdvisor> advisors, int order) {
        return advisors.stream().anyMatch(a -> a.getOrder() == order);
    }

    private static boolean isKnownOrder(int order) {
        for (AuthorizationInterceptorsOrder known : AuthorizationInterceptorsOrder.values()) {
            if (known.getOrder() == order) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Finding the annotations
    // ---------------------------------------------------------------------------------------------------------------

    private List<Found> scan(Method method, Class<?> targetClass) {
        AnnotationTemplateExpressionDefaults defaults = context.getBeanProvider(
                        AnnotationTemplateExpressionDefaults.class)
                .getIfUnique();
        List<Found> found = new ArrayList<>();
        for (Kind kind : Kind.values()) {
            Class<? extends Annotation> type = kind.type(classLoader);
            if (type == null) {
                continue;
            }
            Annotation annotation;
            try {
                annotation = scanner(type, defaults).scan(method, targetClass);
            } catch (AnnotationConfigurationException e) {
                throw new ConflictException(kind, e);
            }
            if (annotation != null) {
                found.add(new Found(kind, annotation, origin(type, method, targetClass)));
            }
        }
        return found;
    }

    private static <A extends Annotation> SecurityAnnotationScanner<A> scanner(
            Class<A> type, AnnotationTemplateExpressionDefaults defaults) {
        return defaults != null
                ? SecurityAnnotationScanners.requireUnique(type, defaults)
                : SecurityAnnotationScanners.requireUnique(type);
    }

    private static final class ConflictException extends AnnotationConfigurationException {
        private static final long serialVersionUID = 1L;
        final transient Kind kind;

        ConflictException(Kind kind, AnnotationConfigurationException cause) {
            super(cause.getMessage(), cause);
            this.kind = kind;
        }
    }

    private static String conflictedKind(RuntimeException e) {
        return e instanceof ConflictException conflict ? conflict.kind.simpleName : "Security";
    }

    /**
     * Where the annotation lives, mirroring the scanner's search order: the method, the same method in superclasses and
     * interfaces, then the class, its superclasses and interfaces. Empty for a plain annotation on the method.
     */
    private static String origin(Class<? extends Annotation> type, Method method, Class<?> targetClass) {
        List<Method> candidates = new ArrayList<>();
        candidates.add(method);
        for (Class<?> c = targetClass.getSuperclass(); c != null && c != Object.class; c = c.getSuperclass()) {
            addDeclared(candidates, c, method);
        }
        for (Class<?> iface : ClassUtils.getAllInterfacesForClassAsSet(targetClass)) {
            addDeclared(candidates, iface, method);
        }
        for (Method candidate : candidates) {
            MergedAnnotation<? extends Annotation> merged =
                    MergedAnnotations.from(candidate, SearchStrategy.DIRECT).get(type);
            if (merged.isPresent()) {
                return via(merged) + (candidate.getDeclaringClass().isInterface() ? onInterface(candidate) : "");
            }
        }
        List<Class<?>> holders = new ArrayList<>();
        for (Class<?> c = targetClass; c != null && c != Object.class; c = c.getSuperclass()) {
            holders.add(c);
        }
        holders.addAll(ClassUtils.getAllInterfacesForClassAsSet(targetClass));
        for (Class<?> holder : holders) {
            MergedAnnotation<? extends Annotation> merged =
                    MergedAnnotations.from(holder, SearchStrategy.DIRECT).get(type);
            if (merged.isPresent()) {
                return via(merged) + (holder.isInterface() ? " on interface " + holder.getSimpleName() : " on class");
            }
        }
        return "";
    }

    private static void addDeclared(List<Method> candidates, Class<?> owner, Method method) {
        try {
            Method declared = owner.getDeclaredMethod(method.getName(), method.getParameterTypes());
            if (!candidates.contains(declared)) {
                candidates.add(declared);
            }
        } catch (NoSuchMethodException ignored) {
            // not declared there
        }
    }

    private static String onInterface(Method candidate) {
        return " on interface " + candidate.getDeclaringClass().getSimpleName();
    }

    private static String via(MergedAnnotation<? extends Annotation> merged) {
        List<Class<? extends Annotation>> chain = merged.getMetaTypes();
        return chain.size() > 1 ? " via @" + chain.get(0).getSimpleName() : "";
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Small helpers
    // ---------------------------------------------------------------------------------------------------------------

    private static MethodLayerResult allSubjects(Collection<Subject> subjects, Verdict verdict, String explanation) {
        Map<Subject, Verdict> verdicts = new LinkedHashMap<>();
        for (Subject subject : subjects) {
            verdicts.put(subject, verdict);
        }
        return MethodLayerResult.of(verdicts, explanation);
    }

    private static String[] values(Annotation annotation) {
        Object value = AnnotationUtils.getValue(annotation);
        return value instanceof String[] array ? array : new String[0];
    }

    /** Collapses whitespace, as the Why column wants. Expressions are otherwise written as declared. */
    private static String normalize(String expression) {
        return expression == null ? "" : expression.trim().replaceAll("\\s+", " ");
    }

    private static Class<? extends Annotation> load(String name, ClassLoader loader) {
        if (!ClassUtils.isPresent(name, loader)) {
            return null;
        }
        return ClassUtils.resolveClassName(name, loader).asSubclass(Annotation.class);
    }
}
