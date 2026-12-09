package io.github.eduu115.authzsnapshot.servlet.discovery;

import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.EndpointSource;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.StringJoiner;
import java.util.TreeMap;
import org.springframework.context.ApplicationContext;
import org.springframework.util.ClassUtils;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.support.RouterFunctionMapping;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping;
import org.springframework.web.servlet.resource.ResourceHttpRequestHandler;

/**
 * Finds every endpoint of a Servlet/MVC application (design §4.1, conventions in {@code fixtures/golden/SPEC.md}).
 *
 * <ul>
 *   <li>Walks every {@code RequestMappingInfoHandlerMapping} bean, not only {@code requestMappingHandlerMapping}.
 *   <li>One row per declared HTTP method and pattern. An empty method set means GET, POST, PUT, PATCH and DELETE, each
 *       its own row. Implicit HEAD/OPTIONS get no row.
 *   <li>Actuator endpoints: handler {@code actuator:<endpointId>}, the discovery page is {@code actuator:links}, source
 *       {@code ACTUATOR}. The {@code /actuator/**} catch-all is dropped. No compile-time dependency on Spring Boot.
 *   <li>Excluded by default: {@code BasicErrorController} ({@code /error}) and static resources.
 *   <li>Router functions: listed with source {@code ROUTER_FUNCTION} and a review reason.
 *   <li>The result is sorted like the matrix ({@link io.github.eduu115.authzsnapshot.core.model.Endpoint} order) and
 *       has no duplicate keys.
 * </ul>
 */
public final class EndpointDiscovery {

    private static final String BASIC_ERROR_CONTROLLER = "BasicErrorController";
    private static final String BOOT_PREFIX = "org.springframework.boot.";
    private static final String ROUTER_FUNCTION_REASON =
            "Router function route: path and request conditions are approximate and are not analysed";

    /** What an empty {@code methods} condition stands for: every method Spring would route. */
    private static final List<HttpMethod> ALL_METHODS =
            List.of(HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE);

    private final ApplicationContext context;

    public EndpointDiscovery(ApplicationContext context) {
        this.context = Objects.requireNonNull(context, "context");
    }

    public List<DiscoveredEndpoint> discover() {
        List<Candidate> candidates = new ArrayList<>();
        // Bean names sort the mappings so the outcome never depends on the context's iteration order.
        Map<String, RequestMappingInfoHandlerMapping> mappings =
                new TreeMap<>(context.getBeansOfType(RequestMappingInfoHandlerMapping.class));
        mappings.values().forEach(mapping -> collectMappings(mapping, candidates));
        new TreeMap<>(context.getBeansOfType(RouterFunctionMapping.class))
                .values()
                .forEach(mapping -> collectRouterFunctions(mapping, candidates));
        return resolve(candidates);
    }

    // ---- request mappings ------------------------------------------------------------------------------------------

    private void collectMappings(RequestMappingInfoHandlerMapping mapping, List<Candidate> out) {
        boolean actuator = ActuatorSupport.isActuatorMapping(mapping);
        for (Map.Entry<RequestMappingInfo, HandlerMethod> entry :
                mapping.getHandlerMethods().entrySet()) {
            RequestMappingInfo info = entry.getKey();
            HandlerMethod handler = entry.getValue();
            if (isExcluded(handler, actuator)) {
                continue;
            }
            Set<String> patterns = info.getPatternValues();
            Set<RequestMethod> declared = info.getMethodsCondition().getMethods();
            for (String rawPattern : patterns.isEmpty() ? Set.of("/") : patterns) {
                String pattern = normalizePattern(rawPattern);
                String label = actuator
                        ? ActuatorSupport.label(mapping, handler, pattern).orElse(classLabel(handler))
                        : classLabel(handler);
                EndpointSource source = actuator ? EndpointSource.ACTUATOR : EndpointSource.MVC;
                SamplePaths.Sample sample = SamplePaths.sample(pattern, handler);
                for (HttpMethod method : methods(declared)) {
                    out.add(new Candidate(method, pattern, label, source, handler, sample, extraConditions(info)));
                }
            }
        }
    }

    private static boolean isExcluded(HandlerMethod handler, boolean actuator) {
        Class<?> type = handler.getBeanType();
        if (actuator && ActuatorSupport.isCatchAll(handler)) {
            return true;
        }
        if (ResourceHttpRequestHandler.class.isAssignableFrom(type)) {
            return true;
        }
        for (Class<?> each = type; each != null; each = each.getSuperclass()) {
            if (each.getSimpleName().equals(BASIC_ERROR_CONTROLLER)
                    && each.getName().startsWith(BOOT_PREFIX)) {
                return true;
            }
        }
        return false;
    }

    private static List<HttpMethod> methods(Set<RequestMethod> declared) {
        if (declared.isEmpty()) {
            return ALL_METHODS;
        }
        EnumSet<HttpMethod> methods = EnumSet.noneOf(HttpMethod.class);
        for (RequestMethod method : declared) {
            methods.add(HttpMethod.valueOf(method.name()));
        }
        return List.copyOf(methods);
    }

    private static String classLabel(HandlerMethod handler) {
        Class<?> userClass = ClassUtils.getUserClass(handler.getBeanType());
        return userClass.getSimpleName() + "#" + handler.getMethod().getName();
    }

    private static String normalizePattern(String pattern) {
        if (pattern == null || pattern.isEmpty()) {
            return "/";
        }
        return pattern.startsWith("/") ? pattern : "/" + pattern;
    }

    /** Only used when two mappings share method and path, so the rows stay distinguishable. */
    private static String extraConditions(RequestMappingInfo info) {
        StringJoiner joiner = new StringJoiner("; ");
        addConditions(joiner, "consumes", info.getConsumesCondition().getExpressions());
        addConditions(joiner, "produces", info.getProducesCondition().getExpressions());
        addConditions(joiner, "params", info.getParamsCondition().getExpressions());
        addConditions(joiner, "headers", info.getHeadersCondition().getExpressions());
        return joiner.toString();
    }

    private static void addConditions(StringJoiner joiner, String name, Set<? extends Object> expressions) {
        if (expressions.isEmpty()) {
            return;
        }
        List<String> parts = new ArrayList<>();
        expressions.forEach(expression -> parts.add(expression.toString()));
        parts.sort(Comparator.naturalOrder());
        joiner.add(name + "=" + String.join(",", parts));
    }

    // ---- router functions ------------------------------------------------------------------------------------------

    private void collectRouterFunctions(RouterFunctionMapping mapping, List<Candidate> out) {
        RouterFunction<?> routerFunction = mapping.getRouterFunction();
        if (routerFunction == null) {
            return;
        }
        for (RouterFunctionSupport.Route route : RouterFunctionSupport.routes(routerFunction)) {
            String pattern = normalizePattern(route.path());
            SamplePaths.Sample sample = SamplePaths.sample(pattern, null);
            String reason = sample.reviewReason() != null
                    ? ROUTER_FUNCTION_REASON + ". " + sample.reviewReason()
                    : ROUTER_FUNCTION_REASON;
            for (HttpMethod method : route.methods()) {
                out.add(new Candidate(
                        method,
                        pattern,
                        "-",
                        EndpointSource.ROUTER_FUNCTION,
                        null,
                        new SamplePaths.Sample(sample.path(), reason),
                        ""));
            }
        }
    }

    // ---- uniqueness and order --------------------------------------------------------------------------------------

    private static List<DiscoveredEndpoint> resolve(List<Candidate> candidates) {
        // The same method on the same path served by the same handler twice is one endpoint, not a clash.
        Map<String, Candidate> distinct = new LinkedHashMap<>();
        candidates.stream()
                .sorted(Comparator.comparing(Candidate::path)
                        .thenComparing(Candidate::method)
                        .thenComparing(Candidate::handlerLabel)
                        .thenComparing(Candidate::extra))
                .forEach(c -> distinct.putIfAbsent(c.identity(), c));

        Map<String, List<Candidate>> byKey = new LinkedHashMap<>();
        distinct.values()
                .forEach(c -> byKey.computeIfAbsent(c.method + " " + c.path, k -> new ArrayList<>())
                        .add(c));

        List<DiscoveredEndpoint> result = new ArrayList<>();
        for (List<Candidate> group : byKey.values()) {
            boolean clash = group.size() > 1;
            Map<String, Candidate> used = new LinkedHashMap<>();
            for (Candidate c : group) {
                String conditions = clash ? c.extra : "";
                if (clash && used.containsKey(conditions)) {
                    conditions = (conditions.isEmpty() ? "" : conditions + "; ") + "handler=" + c.handlerLabel;
                }
                if (used.putIfAbsent(conditions, c) == null) {
                    result.add(c.toDiscovered(conditions));
                }
            }
        }
        result.sort(Comparator.comparing(DiscoveredEndpoint::endpoint));
        return List.copyOf(result);
    }

    private record Candidate(
            HttpMethod method,
            String path,
            String handlerLabel,
            EndpointSource source,
            HandlerMethod handler,
            SamplePaths.Sample sample,
            String extra) {

        String identity() {
            return method + " " + path + " " + handlerLabel + " " + extra;
        }

        DiscoveredEndpoint toDiscovered(String conditions) {
            Endpoint endpoint = new Endpoint(method, path, conditions, handlerLabel, source);
            return new DiscoveredEndpoint(endpoint, handler, sample.path(), sample.reviewReason());
        }
    }
}
