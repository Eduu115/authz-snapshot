package io.github.eduu115.authzsnapshot.servlet.discovery;

import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import java.util.Objects;
import java.util.Optional;
import org.springframework.web.method.HandlerMethod;

/**
 * One row of the matrix as discovery sees it: the endpoint, the handler that serves it and a concrete path to build the
 * synthetic request from.
 *
 * @param endpoint the row key. {@code path} is the mapping pattern as declared (for example {@code /api/items/{id}}),
 *     without the servlet prefix or the context path.
 * @param handlerMethod the MVC handler; {@code null} when there is none (router functions).
 * @param samplePath a concrete path that the pattern matches, without servlet prefix or context path. Path variables
 *     are filled from the parameter type ({@code Long}/{@code Integer}/{@code int} → {@code 1}, {@code UUID} → a fixed
 *     one, anything else → {@code x}) and a trailing {@code /**} becomes {@code /1}. {@code null} when no sample could
 *     be generated; then {@code reviewReason} says why.
 * @param reviewReason why every cell of this row must be {@code !}; {@code null} when the row can be analysed.
 */
public record DiscoveredEndpoint(
        Endpoint endpoint, HandlerMethod handlerMethod, String samplePath, String reviewReason) {

    public DiscoveredEndpoint {
        Objects.requireNonNull(endpoint, "endpoint");
        if (samplePath == null && reviewReason == null) {
            throw new IllegalArgumentException("An endpoint without a sample path needs a review reason: " + endpoint);
        }
        if (samplePath != null && !samplePath.startsWith("/")) {
            throw new IllegalArgumentException("Sample path must start with '/': " + samplePath);
        }
    }

    public Optional<HandlerMethod> handlerMethodIfAny() {
        return Optional.ofNullable(handlerMethod);
    }

    public Optional<String> reviewReasonIfAny() {
        return Optional.ofNullable(reviewReason);
    }
}
