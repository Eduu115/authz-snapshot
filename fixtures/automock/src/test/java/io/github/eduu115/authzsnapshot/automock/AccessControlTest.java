package io.github.eduu115.authzsnapshot.automock;

import io.github.eduu115.authzsnapshot.junit.AuthzReport;
import io.github.eduu115.authzsnapshot.junit.slice.AuthzSnapshotTest;
import org.junit.jupiter.api.Test;

@AuthzSnapshotTest(snapshot = "../expected/authz-snapshot.md")
class AccessControlTest {

    @Test
    void matrix(AuthzReport report) {
        report.assertMatchesSnapshot();
    }
}
