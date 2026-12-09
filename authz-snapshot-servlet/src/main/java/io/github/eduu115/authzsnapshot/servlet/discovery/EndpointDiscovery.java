package io.github.eduu115.authzsnapshot.servlet.discovery;

import java.util.List;
import java.util.Objects;
import org.springframework.context.ApplicationContext;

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

    private final ApplicationContext context;

    public EndpointDiscovery(ApplicationContext context) {
        this.context = Objects.requireNonNull(context, "context");
    }

    public List<DiscoveredEndpoint> discover() {
        throw new UnsupportedOperationException("EndpointDiscovery is not implemented yet");
    }
}
