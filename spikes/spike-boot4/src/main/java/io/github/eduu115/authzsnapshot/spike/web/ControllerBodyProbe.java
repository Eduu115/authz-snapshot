package io.github.eduu115.authzsnapshot.spike.web;

import java.util.concurrent.atomic.AtomicInteger;

/** Counts how many times a controller body was entered. Must stay at 0 in every test. */
public final class ControllerBodyProbe {

    public static final AtomicInteger EXECUTIONS = new AtomicInteger();

    private ControllerBodyProbe() {
    }

    public static IllegalStateException executed() {
        EXECUTIONS.incrementAndGet();
        return new IllegalStateException("controller body executed");
    }
}
