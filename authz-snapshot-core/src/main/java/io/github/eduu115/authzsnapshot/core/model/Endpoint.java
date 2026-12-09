package io.github.eduu115.authzsnapshot.core.model;

import java.util.Comparator;
import java.util.Objects;

/**
 * One callable operation of the application: an HTTP method on a path pattern, served by a handler.
 *
 * @param method the HTTP method
 * @param path the path pattern as declared by the application, starting with {@code /} (for example
 *     {@code /api/items/{id}}); it does not include the servlet path prefix or the context path
 * @param conditions extra request conditions that distinguish two endpoints with the same method and path (for example
 *     {@code consumes=application/json}); empty when there are none
 * @param handler a short, stable label of the code that serves the endpoint (for example
 *     {@code ItemController#update}); {@code -} when there is no meaningful handler
 * @param source where the endpoint was discovered
 */
public record Endpoint(HttpMethod method, String path, String conditions, String handler, EndpointSource source)
        implements Comparable<Endpoint> {

    private static final Comparator<Endpoint> ORDER =
            Comparator.comparing(Endpoint::path).thenComparing(Endpoint::method).thenComparing(Endpoint::conditions);

    public Endpoint {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(conditions, "conditions");
        Objects.requireNonNull(handler, "handler");
        Objects.requireNonNull(source, "source");
        if (!path.startsWith("/")) {
            throw new IllegalArgumentException("Endpoint path must start with '/': " + path);
        }
        if (handler.isBlank()) {
            throw new IllegalArgumentException("Endpoint handler must not be blank; use '-' when there is none");
        }
    }

    /** Convenience factory for an MVC endpoint without extra conditions. */
    public static Endpoint mvc(HttpMethod method, String path, String handler) {
        return new Endpoint(method, path, "", handler, EndpointSource.MVC);
    }

    /**
     * The identity of this endpoint inside a matrix: method, path and conditions. Two endpoints with the same key are
     * the same endpoint, even if their handler label changed. Snapshot diffs and baselines match on this key.
     */
    public String key() {
        return method + " " + path + (conditions.isEmpty() ? "" : " [" + conditions + "]");
    }

    @Override
    public int compareTo(Endpoint other) {
        return ORDER.compare(this, other);
    }
}
