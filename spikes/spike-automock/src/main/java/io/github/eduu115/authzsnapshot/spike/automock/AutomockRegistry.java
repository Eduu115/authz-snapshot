package io.github.eduu115.authzsnapshot.spike.automock;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/** Remembers which types were mocked, so a test (and the log) can say so. */
public final class AutomockRegistry {

    public static final String BEAN_NAME = "authzSnapshotAutomocks";

    private final Set<String> types = Collections.synchronizedSet(new LinkedHashSet<>());

    void record(Class<?> type) {
        types.add(type.getName());
    }

    public Set<String> mockedTypes() {
        synchronized (types) {
            return new LinkedHashSet<>(types);
        }
    }
}
