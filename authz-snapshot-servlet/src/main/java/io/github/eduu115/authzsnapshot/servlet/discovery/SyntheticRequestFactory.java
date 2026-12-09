package io.github.eduu115.authzsnapshot.servlet.discovery;

import java.util.Objects;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;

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

    private final ApplicationContext context;

    public SyntheticRequestFactory(ApplicationContext context) {
        this.context = Objects.requireNonNull(context, "context");
    }

    /** The servlet prefix in use, {@code ""} when the dispatcher is mapped to {@code /}. Never ends with {@code /}. */
    public String servletPrefix() {
        throw new UnsupportedOperationException("SyntheticRequestFactory is not implemented yet");
    }

    /**
     * A new request for the endpoint, ready to be matched against filter chains.
     *
     * @throws IllegalArgumentException when the endpoint has no sample path
     */
    public MockHttpServletRequest create(DiscoveredEndpoint endpoint) {
        throw new UnsupportedOperationException("SyntheticRequestFactory is not implemented yet");
    }
}
