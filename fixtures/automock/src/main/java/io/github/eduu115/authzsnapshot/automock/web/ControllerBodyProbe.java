package io.github.eduu115.authzsnapshot.automock.web;

import java.util.concurrent.atomic.AtomicInteger;

/** Counts controller bodies that were executed. Analysis and oracle must keep this at zero. */
public final class ControllerBodyProbe {

    public static final AtomicInteger EXECUTIONS = new AtomicInteger();

    private ControllerBodyProbe() {
    }

    /** Called by every controller body: records the execution and returns the exception to throw. */
    public static IllegalStateException executed() {
        EXECUTIONS.incrementAndGet();
        return new IllegalStateException("controller body executed");
    }
}
