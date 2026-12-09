package io.github.eduu115.authzsnapshot.junit.slice;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/** The types that were replaced by mocks in a context. Available as the bean {@value #BEAN_NAME}. */
public final class AutomockRegistry {

    public static final String BEAN_NAME = "authzSnapshotAutomocks";

    private final Set<String> types = Collections.synchronizedSet(new LinkedHashSet<>());

    private final Set<String> bound = Collections.synchronizedSet(new LinkedHashSet<>());

    void recordBound(Class<?> type) {
        bound.add(type.getName());
    }

    /** Names of the {@code @ConfigurationProperties} types that were bound for real instead of mocked. */
    public Set<String> boundTypes() {
        synchronized (bound) {
            return new LinkedHashSet<>(bound);
        }
    }

    void record(Class<?> type) {
        types.add(type.getName());
    }

    /** Names of the mocked types, in the order they were first needed. */
    public Set<String> mockedTypes() {
        synchronized (types) {
            return new LinkedHashSet<>(types);
        }
    }
}
