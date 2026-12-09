package io.github.eduu115.authzsnapshot.servlet.discovery;

import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.springframework.web.servlet.function.RequestPredicate;
import org.springframework.web.servlet.function.RequestPredicates;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;

/**
 * Lists the routes of a {@link RouterFunction} through {@link RouterFunctions.Visitor}.
 *
 * <p>Both visitor interfaces gained abstract methods between Framework 6.2 and 7.0 (for example
 * {@code RequestPredicates.Visitor#version}), so they are implemented with dynamic proxies that ignore what they do not
 * know. The result is approximate by nature: headers, parameters, negations and custom predicates are not interpreted,
 * so every route needs review.
 */
final class RouterFunctionSupport {

    /** One route as far as the visitor could tell. */
    record Route(Set<HttpMethod> methods, String path) {}

    private RouterFunctionSupport() {}

    static List<Route> routes(RouterFunction<?> routerFunction) {
        List<Route> routes = new ArrayList<>();
        Deque<Condition> nesting = new ArrayDeque<>();
        InvocationHandler handler = (proxy, method, args) -> {
            switch (method.getName()) {
                case "startNested" -> nesting.push(Condition.of((RequestPredicate) args[0]));
                case "endNested" -> nesting.pop();
                case "route" -> {
                    Condition own = Condition.of((RequestPredicate) args[0]);
                    for (Route route : combine(nesting, own)) {
                        routes.add(route);
                    }
                }
                default -> {
                    // resources, attributes and unknown functions have no path to list.
                }
            }
            return defaultValue(method.getReturnType());
        };
        Object visitor = Proxy.newProxyInstance(
                RouterFunctions.Visitor.class.getClassLoader(),
                new Class<?>[] {RouterFunctions.Visitor.class},
                handler);
        routerFunction.accept((RouterFunctions.Visitor) visitor);
        return routes;
    }

    private static List<Route> combine(Deque<Condition> nesting, Condition own) {
        // Outermost first: the deque is a stack, so iterate it from the bottom.
        List<Condition> chain = new ArrayList<>();
        nesting.descendingIterator().forEachRemaining(chain::add);
        chain.add(own);
        List<String> paths = List.of("");
        EnumSet<HttpMethod> methods = null;
        for (Condition condition : chain) {
            if (!condition.paths.isEmpty()) {
                List<String> next = new ArrayList<>();
                for (String prefix : paths) {
                    for (String path : condition.paths) {
                        next.add(prefix + path);
                    }
                }
                paths = next;
            }
            if (!condition.methods.isEmpty()) {
                if (methods == null) {
                    methods = EnumSet.copyOf(condition.methods);
                } else {
                    methods.retainAll(condition.methods);
                }
            }
        }
        Set<HttpMethod> effective = methods == null
                ? EnumSet.of(HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE)
                : methods;
        List<Route> routes = new ArrayList<>();
        for (String path : paths) {
            routes.add(new Route(effective, path.isEmpty() ? "/**" : path));
        }
        return routes;
    }

    /** Methods and paths found in one predicate; {@code or} simply adds alternatives. */
    private static final class Condition {
        final Set<HttpMethod> methods = EnumSet.noneOf(HttpMethod.class);
        final List<String> paths = new ArrayList<>();

        static Condition of(RequestPredicate predicate) {
            Condition condition = new Condition();
            InvocationHandler handler = (proxy, method, args) -> {
                switch (method.getName()) {
                    case "method" -> {
                        for (Object each : (Collection<?>) args[0]) {
                            String name = each.toString();
                            for (HttpMethod candidate : HttpMethod.values()) {
                                if (candidate.name().equals(name)) {
                                    condition.methods.add(candidate);
                                }
                            }
                        }
                    }
                    case "path" -> condition.paths.add(normalize((String) args[0]));
                    default -> {
                        // headers, params, extensions, versions, negations and custom predicates are not interpreted.
                    }
                }
                return defaultValue(method.getReturnType());
            };
            Object visitor = Proxy.newProxyInstance(
                    RequestPredicates.Visitor.class.getClassLoader(),
                    new Class<?>[] {RequestPredicates.Visitor.class},
                    handler);
            predicate.accept((RequestPredicates.Visitor) visitor);
            return condition;
        }

        private static String normalize(String path) {
            return path.startsWith("/") ? path : "/" + path;
        }
    }

    private static Object defaultValue(Class<?> type) {
        if (type == boolean.class) {
            return false;
        }
        return null;
    }
}
