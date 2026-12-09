package io.github.eduu115.authzsnapshot.core.model;

/** HTTP methods, in the order rows are sorted within the same path. */
public enum HttpMethod {
    GET,
    HEAD,
    POST,
    PUT,
    PATCH,
    DELETE,
    OPTIONS,
    TRACE;

    /** Methods that change state. Used by findings such as "write allowed to anonymous". */
    public boolean isWrite() {
        return this == POST || this == PUT || this == PATCH || this == DELETE;
    }
}
