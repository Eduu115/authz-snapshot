package es.gubia.authzsnapshot.junit.slice;

import es.gubia.authzsnapshot.junit.AuthzSnapshotTest;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;

/** What a test class asked for. It is part of the key of the Spring context cache, so it compares by value. */
record SliceOptions(boolean automock, Set<String> noMock, AuthzSnapshotTest.Scan scan, Set<String> keep) {

    static SliceOptions of(AuthzSnapshotTest annotation) {
        return new SliceOptions(
                annotation.automock(), names(annotation.noMock()), annotation.scan(), names(annotation.keep()));
    }

    private static Set<String> names(Class<?>[] types) {
        return Set.copyOf(new TreeSet<>(Arrays.stream(types).map(Class::getName).toList()));
    }
}
