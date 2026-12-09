package io.github.eduu115.authzsnapshot.core.model;

/** Where an endpoint was discovered. */
public enum EndpointSource {
    /** A {@code @RequestMapping} handler method. */
    MVC,
    /** A Spring Boot Actuator operation. */
    ACTUATOR,
    /** A functional {@code RouterFunction} route; its path is approximate. */
    ROUTER_FUNCTION,
    /** Anything else (static resources, custom handler mappings). */
    OTHER
}
