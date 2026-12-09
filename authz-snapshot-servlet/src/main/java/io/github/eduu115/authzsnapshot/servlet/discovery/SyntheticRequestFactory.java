package io.github.eduu115.authzsnapshot.servlet.discovery;

import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.util.ClassUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;

/**
 * Builds the synthetic request for an endpoint (design §4.3 and the M1 results, technique 1 and 2).
 *
 * <p>The request is shaped like the one MockMvc builds, because that is the form proven to match chains and rules
 * exactly like a real request on Security 6.5 and 7.x:
 *
 * <ul>
 *   <li>{@code requestURI = contextPath + servletPrefix + samplePath};
 *   <li>{@code contextPath} from the application ({@code server.servlet.context-path}, else {@code ""});
 *   <li>{@code servletPath = servletPrefix} and {@code pathInfo = samplePath} when there is a prefix; with no prefix,
 *       {@code servletPath = ""} and {@code pathInfo = samplePath};
 *   <li>the prefix comes from the application ({@code spring.mvc.servlet.path}), never guessed;
 *   <li>dispatcher type {@code REQUEST}, the endpoint's HTTP method, and the application's own {@code ServletContext}
 *       when the context is a web context.
 * </ul>
 *
 * Getting this wrong fails silently in 6.5 (rules stop matching), so the factory is covered by tests on both lines.
 */
public final class SyntheticRequestFactory {

    static final String SERVLET_PATH_PROPERTY = "spring.mvc.servlet.path";
    static final String CONTEXT_PATH_PROPERTY = "server.servlet.context-path";

    private final ApplicationContext context;
    private final String servletPrefix;
    private final String contextPath;

    public SyntheticRequestFactory(ApplicationContext context) {
        this.context = Objects.requireNonNull(context, "context");
        this.servletPrefix = resolveServletPrefix(context);
        this.contextPath = resolveContextPath(context);
    }

    /** The servlet prefix in use, {@code ""} when the dispatcher is mapped to {@code /}. Never ends with {@code /}. */
    public String servletPrefix() {
        return servletPrefix;
    }

    /** The context path in use, {@code ""} for the root context. Never ends with {@code /}. */
    public String contextPath() {
        return contextPath;
    }

    /**
     * A new request for the endpoint, ready to be matched against filter chains.
     *
     * @throws IllegalArgumentException when the endpoint has no sample path
     */
    public MockHttpServletRequest create(DiscoveredEndpoint endpoint) {
        Objects.requireNonNull(endpoint, "endpoint");
        String samplePath = endpoint.samplePath();
        if (samplePath == null) {
            throw new IllegalArgumentException("Endpoint has no sample path (" + endpoint.reviewReason() + "): "
                    + endpoint.endpoint().key());
        }
        ServletContext servletContext = context instanceof WebApplicationContext web ? web.getServletContext() : null;
        MockHttpServletRequest request = new MockHttpServletRequest(
                servletContext, endpoint.endpoint().method().name(), contextPath + servletPrefix + samplePath);
        request.setContextPath(contextPath);
        request.setServletPath(servletPrefix);
        request.setPathInfo(samplePath);
        request.setDispatcherType(jakarta.servlet.DispatcherType.REQUEST);
        return request;
    }

    private static String resolveServletPrefix(ApplicationContext context) {
        String configured = context.getEnvironment().getProperty(SERVLET_PATH_PROPERTY);
        if (configured != null) {
            return normalizePrefix(configured);
        }
        // Plain Spring or a custom registration: the real container knows where the DispatcherServlet is mapped.
        if (context instanceof WebApplicationContext web && web.getServletContext() != null) {
            String fromRegistration = prefixFromRegistrations(web.getServletContext());
            if (fromRegistration != null) {
                return fromRegistration;
            }
        }
        return "";
    }

    private static String prefixFromRegistrations(ServletContext servletContext) {
        Map<String, ? extends ServletRegistration> registrations = servletContext.getServletRegistrations();
        if (registrations == null) {
            return null;
        }
        for (ServletRegistration registration : registrations.values()) {
            if (!isDispatcherServlet(registration.getClassName())) {
                continue;
            }
            Set<String> mappings = Set.copyOf(registration.getMappings());
            if (mappings.size() == 1) {
                String mapping = mappings.iterator().next();
                return mapping.endsWith("/*") ? normalizePrefix(mapping) : "";
            }
        }
        return null;
    }

    private static boolean isDispatcherServlet(String className) {
        if (className == null) {
            return false;
        }
        try {
            return DispatcherServlet.class.isAssignableFrom(
                    ClassUtils.forName(className, DispatcherServlet.class.getClassLoader()));
        } catch (ClassNotFoundException | LinkageError e) {
            return false;
        }
    }

    private static String resolveContextPath(ApplicationContext context) {
        Environment environment = context.getEnvironment();
        String configured = environment.getProperty(CONTEXT_PATH_PROPERTY);
        if (configured != null) {
            return normalizePrefix(configured);
        }
        if (context instanceof WebApplicationContext web && web.getServletContext() != null) {
            return normalizePrefix(web.getServletContext().getContextPath());
        }
        return "";
    }

    /** {@code ""}, {@code "/"} and {@code "/*"} mean no prefix; otherwise a leading slash and no trailing one. */
    static String normalizePrefix(String raw) {
        if (raw == null) {
            return "";
        }
        String value = raw.trim();
        if (value.endsWith("/*")) {
            value = value.substring(0, value.length() - 2);
        }
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        if (!StringUtils.hasText(value)) {
            return "";
        }
        return value.startsWith("/") ? value : "/" + value;
    }
}
