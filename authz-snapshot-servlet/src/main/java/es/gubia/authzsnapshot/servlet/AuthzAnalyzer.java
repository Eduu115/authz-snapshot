package es.gubia.authzsnapshot.servlet;

import es.gubia.authzsnapshot.core.model.AccessMatrix;
import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.servlet.discovery.DiscoveredEndpoint;
import es.gubia.authzsnapshot.servlet.discovery.EndpointDiscovery;
import es.gubia.authzsnapshot.servlet.discovery.SyntheticRequestFactory;
import es.gubia.authzsnapshot.servlet.http.HttpLayerAnalyzer;
import es.gubia.authzsnapshot.servlet.http.HttpLayerResult;
import es.gubia.authzsnapshot.servlet.method.MethodLayerAnalyzer;
import es.gubia.authzsnapshot.servlet.method.MethodLayerResult;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.springframework.context.ApplicationContext;
import org.springframework.web.method.HandlerMethod;

/**
 * Computes the access matrix of a Spring Security Servlet/MVC application from its running context (design §4).
 *
 * <pre>{@code
 * @SpringBootTest   // or @WebMvcTest with the security configuration imported
 * class AccessMatrixTest {
 *     @Autowired ApplicationContext context;
 *
 *     @Test
 *     void printTheMatrix() {
 *         System.out.println(AuthzAnalyzer.analyze(context).toMarkdown());
 *     }
 * }
 * }</pre>
 *
 * <ol>
 *   <li>Endpoints come from {@link EndpointDiscovery}.
 *   <li>Subjects are {@code anon}, {@code auth} and every authority named in the HTTP rules and in the security
 *       annotations, with the role prefix applied. In annotations that includes values read from beans or static
 *       fields, such as {@code hasRole(@roles.ADMIN)}. Roles that only exist through a role hierarchy cannot be enumerated;
 *       they still count when Spring evaluates a rule.
 *   <li>Each cell is {@code http ∧ method} with three-valued logic (§4.6): ✗ wins, then {@code !}, then {@code ?}.
 *   <li>A row discovery could not sample is {@code !} in every cell, with the reason in the Why column.
 * </ol>
 *
 * No controller, service or filter body runs, other than the authorization managers. The only application code that
 * can run is a property getter named in a security expression, such as {@code @roles.admin}, which is read the way
 * Spring reads it.
 */
public final class AuthzAnalyzer {

    private static final String WHY_SEPARATOR = " · ";
    private static final String CUSTOM_FILTERS_NOTE = "Custom filters, not interpreted: ";
    private static final String DEFAULT_TITLE = "application";

    private AuthzAnalyzer() {}

    /** Analyses the context; the title is {@code spring.application.name}, or {@code application}. */
    public static AnalysisResult analyze(ApplicationContext context) {
        return analyze(context, AnalysisOptions.defaults());
    }

    public static AnalysisResult analyze(ApplicationContext context, String title) {
        Objects.requireNonNull(title, "title");
        return analyze(context, AnalysisOptions.defaults().withTitle(title));
    }

    public static AnalysisResult analyze(ApplicationContext context, AnalysisOptions options) {
        Objects.requireNonNull(context, "context");
        Objects.requireNonNull(options, "options");
        String title = options.titleIfAny().orElseGet(() -> defaultTitle(context));

        List<DiscoveredEndpoint> endpoints = new EndpointDiscovery(context)
                .discover().stream()
                        .filter(endpoint ->
                                !options.excludes(endpoint.endpoint().path()))
                        .toList();
        if (WithoutSpringSecurity.applies(context.getClassLoader())) {
            return WithoutSpringSecurity.analyze(title, endpoints, options);
        }
        return withSpringSecurity(context, title, endpoints, options);
    }

    /** Kept apart so that this class can be loaded and linked in an application without Spring Security. */
    private static AnalysisResult withSpringSecurity(
            ApplicationContext context, String title, List<DiscoveredEndpoint> endpoints, AnalysisOptions options) {
        SyntheticRequestFactory requests = new SyntheticRequestFactory(context);
        HttpLayerAnalyzer http = new HttpLayerAnalyzer(context);
        MethodLayerAnalyzer method = new MethodLayerAnalyzer(context);

        List<Subject> subjects = subjects(http, method, handlers(endpoints), options.extraAuthorities());

        List<Built> built = new ArrayList<>(endpoints.size());
        for (DiscoveredEndpoint endpoint : endpoints) {
            built.add(row(endpoint, subjects, requests, http, method));
        }
        // The matrix sorts its rows; facts follow the same order.
        built.sort((a, b) -> a.row().endpoint().compareTo(b.row().endpoint()));
        List<AccessRow> rows = built.stream().map(Built::row).toList();
        List<RowFacts> facts = built.stream().map(Built::facts).toList();

        List<String> notes = new ArrayList<>();
        List<String> customFilters = http.customFilters();
        if (!customFilters.isEmpty()) {
            notes.add(CUSTOM_FILTERS_NOTE
                    + String.join(
                            ", ",
                            customFilters.stream()
                                    .map(filter -> "`" + filter + "`")
                                    .toList()));
        }

        AccessMatrix matrix = new AccessMatrix(title, subjects, notes, rows);
        List<String> warnings = new ArrayList<>(http.warnings());
        warnings.addAll(method.warnings());
        return new AnalysisResult(matrix, http.rules(), method.methodSecurityEnabled(), warnings, facts);
    }

    private static List<HandlerMethod> handlers(List<DiscoveredEndpoint> endpoints) {
        List<HandlerMethod> handlers = new ArrayList<>();
        endpoints.forEach(endpoint -> endpoint.handlerMethodIfAny().ifPresent(handlers::add));
        return handlers;
    }

    private static String defaultTitle(ApplicationContext context) {
        String name = context.getEnvironment().getProperty("spring.application.name");
        return name == null || name.isBlank() ? DEFAULT_TITLE : name.strip();
    }

    private static List<Subject> subjects(
            HttpLayerAnalyzer http,
            MethodLayerAnalyzer method,
            Collection<HandlerMethod> handlers,
            Set<String> extraAuthorities) {
        Set<String> authorities = new TreeSet<>(http.referencedAuthorities());
        authorities.addAll(method.referencedAuthorities(handlers));
        authorities.addAll(extraAuthorities);
        Set<Subject> subjects = new LinkedHashSet<>();
        subjects.add(Subject.anonymous());
        subjects.add(Subject.authenticated());
        authorities.forEach(authority -> subjects.add(Subject.authority(authority)));
        return List.copyOf(subjects);
    }

    private record Built(AccessRow row, RowFacts facts) {}

    private static Built row(
            DiscoveredEndpoint endpoint,
            List<Subject> subjects,
            SyntheticRequestFactory requests,
            HttpLayerAnalyzer http,
            MethodLayerAnalyzer method) {
        HandlerMethod handler = endpoint.handlerMethod();
        boolean annotated = handler != null && method.hasSecurityAnnotations(handler);
        Optional<String> review = endpoint.reviewReasonIfAny();
        if (review.isPresent()) {
            AccessRow row =
                    AccessRow.of(endpoint.endpoint(), uniform(subjects, Verdict.REVIEW), "review: " + review.get());
            RowFacts facts = new RowFacts(
                    endpoint.endpoint(), handler, true, new TreeMap<>(), Optional.empty(), annotated, List.of());
            return new Built(row, facts);
        }

        HttpLayerResult httpResult = http.evaluate(requests.create(endpoint), subjects);
        Optional<MethodLayerResult> methodResult =
                endpoint.handlerMethodIfAny().flatMap(h -> method.evaluate(h, subjects));

        Map<Subject, Verdict> cells = new TreeMap<>();
        for (Subject subject : subjects) {
            Verdict cell = httpResult.verdicts().get(subject);
            if (methodResult.isPresent()) {
                cell = cell.and(methodResult.get().verdicts().get(subject));
            }
            cells.put(subject, cell);
        }
        String why = httpResult.explanation()
                + methodResult
                        .map(result -> WHY_SEPARATOR + result.explanation())
                        .orElse("");
        RowFacts facts = new RowFacts(
                endpoint.endpoint(),
                handler,
                httpResult.secured(),
                httpResult.verdicts(),
                methodResult.map(MethodLayerResult::verdicts),
                annotated,
                httpResult.decidingRules());
        return new Built(AccessRow.of(endpoint.endpoint(), cells, why), facts);
    }

    private static Map<Subject, Verdict> uniform(List<Subject> subjects, Verdict verdict) {
        Map<Subject, Verdict> cells = new TreeMap<>();
        subjects.forEach(subject -> cells.put(subject, verdict));
        return cells;
    }
}
