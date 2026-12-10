package io.github.eduu115.authzsnapshot.junit;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.junit.slice.AuthzSnapshotTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** {@code @AuthzSnapshotTest} carries {@code @AuthzSnapshot}, so {@code authz-snapshot.properties} applies to it. */
class AuthzSnapshotTestPropertiesTest {

    private static final Path PROPERTIES = Path.of("target", "test-classes", "authz-snapshot.properties");

    @AuthzSnapshotTest
    static class NoAttributes {}

    @AuthzSnapshotTest(title = "From the annotation")
    static class TitleSet {}

    @AfterEach
    void removeTheFile() throws IOException {
        Files.deleteIfExists(PROPERTIES);
    }

    @Test
    void thePropertiesFileFillsWhatTheAnnotationLeavesEmptyAndLosesToAttributes() throws IOException {
        Files.createDirectories(PROPERTIES.getParent());
        Files.writeString(PROPERTIES, """
                authz.snapshot=target/authz-it/slice-props.md
                authz.title=From properties
                authz.extraAuthorities=ROLE_AUDITOR
                authz.excludePaths=/actuator/**
                """);

        SnapshotSettings settings = SnapshotSettings.resolve(NoAttributes.class);
        assertThat(settings.snapshot())
                .isEqualTo(Path.of("target/authz-it/slice-props.md").toAbsolutePath());
        assertThat(settings.title()).isEqualTo("From properties");
        assertThat(settings.extraAuthorities()).containsExactly("ROLE_AUDITOR");
        assertThat(settings.excludePaths()).containsExactly("/actuator/**");

        assertThat(SnapshotSettings.resolve(TitleSet.class).title()).isEqualTo("From the annotation");
    }
}
