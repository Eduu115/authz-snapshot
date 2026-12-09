package io.github.eduu115.authzsnapshot.servlet.discovery;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.util.ReflectionUtils;
import org.springframework.web.method.HandlerMethod;

/**
 * Recognises Spring Boot Actuator handler mappings without a compile-time dependency on Boot, and names their handlers.
 *
 * <p>The mapping classes live in {@code org.springframework.boot.actuate.endpoint.web.servlet} in Boot 3.x and in
 * {@code org.springframework.boot.webmvc.actuate.endpoint.web} in Boot 4, so classes are recognised by simple name
 * under the {@code org.springframework.boot.} prefix. The endpoint model ({@code getEndpoints()},
 * {@code getEndpointId()}, {@code getOperations()}, {@code getRequestPredicate().getPath()}) is public API of
 * {@code spring-boot-actuator} in both lines and is read by method name.
 */
final class ActuatorSupport {

    private static final String BOOT_PREFIX = "org.springframework.boot.";
    private static final Pattern OPERATION_ID = Pattern.compile("Actuator web endpoint '([^']+)'");

    private ActuatorSupport() {}

    /** True for the web endpoint mappings Boot registers ({@code @Endpoint} beans and {@code @ControllerEndpoint}). */
    static boolean isActuatorMapping(Object mapping) {
        for (Class<?> type = mapping.getClass(); type != null; type = type.getSuperclass()) {
            if (type.getName().startsWith(BOOT_PREFIX)
                    && (type.getSimpleName().equals("AbstractWebMvcEndpointHandlerMapping")
                            || type.getSimpleName().equals("ControllerEndpointHandlerMapping"))) {
                return true;
            }
        }
        return false;
    }

    /** True for the catch-all Boot registers for unexposed endpoints ({@code /actuator/**}). */
    static boolean isCatchAll(HandlerMethod handler) {
        return handler.getBeanType().getSimpleName().equals("CatchAllHandler");
    }

    /**
     * The label of an actuator handler: {@code actuator:links} for the discovery page, {@code actuator:<endpointId>}
     * for an operation. Empty when the handler is a user's {@code @ControllerEndpoint}, which keeps its class label.
     */
    static Optional<String> label(Object mapping, HandlerMethod handler, String pattern) {
        Class<?> beanType = handler.getBeanType();
        if (beanType.getSimpleName().endsWith("LinksHandler")) {
            return Optional.of("actuator:links");
        }
        if (!beanType.getSimpleName().equals("OperationHandler")) {
            return Optional.empty();
        }
        Optional<String> id = endpointId(mapping, pattern);
        if (id.isPresent()) {
            return id.map(value -> "actuator:" + value);
        }
        // Fallback: "Actuator web endpoint '<operation id>'" is the handler's toString in every Boot line.
        Matcher matcher = OPERATION_ID.matcher(String.valueOf(handler.getBean()));
        return Optional.of("actuator:" + (matcher.find() ? matcher.group(1) : "unknown"));
    }

    /** The id of the endpoint whose operation path is the longest suffix of the mapping pattern. */
    private static Optional<String> endpointId(Object mapping, String pattern) {
        Object endpoints = invoke(mapping, "getEndpoints");
        if (!(endpoints instanceof Collection<?> collection)) {
            return Optional.empty();
        }
        String best = null;
        int bestLength = -1;
        for (Object endpoint : collection) {
            String id = String.valueOf(invoke(endpoint, "getEndpointId"));
            for (String path : operationPaths(endpoint)) {
                String suffix = "/" + normalize(path);
                if (pattern.endsWith(suffix) && suffix.length() > bestLength) {
                    best = id;
                    bestLength = suffix.length();
                }
            }
        }
        return Optional.ofNullable(best);
    }

    private static List<String> operationPaths(Object endpoint) {
        List<String> paths = new ArrayList<>();
        Object operations = invoke(endpoint, "getOperations");
        if (operations instanceof Collection<?> collection) {
            for (Object operation : collection) {
                Object predicate = invoke(operation, "getRequestPredicate");
                Object path = predicate == null ? null : invoke(predicate, "getPath");
                if (path != null) {
                    paths.add(path.toString());
                }
            }
        }
        return paths;
    }

    /** Boot spells "the rest of the path" {@code {*name}} in the predicate and {@code **} in the mapping. */
    private static String normalize(String path) {
        String value = path.replaceAll("\\{\\*[^}]*}", "**");
        return value.startsWith("/") ? value.substring(1) : value;
    }

    private static Object invoke(Object target, String name) {
        Method method = ReflectionUtils.findMethod(target.getClass(), name);
        if (method == null) {
            return null;
        }
        ReflectionUtils.makeAccessible(method);
        return ReflectionUtils.invokeMethod(method, target);
    }
}
