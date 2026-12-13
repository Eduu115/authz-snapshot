package es.gubia.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.core.report.JsonReport;
import es.gubia.authzsnapshot.junit.AuthzReport;
import es.gubia.authzsnapshot.servlet.AuthzAnalyzer;
import org.junit.jupiter.api.Test;

/**
 * The fixture runs against the installed jars, so it can check what unit tests inside the library cannot: every jar
 * carries its version in the manifest. AuthzReport writes that version into authz-report.json and authz.sarif;
 * without it the reports say "dev".
 */
class LibraryVersionTest {

    @Test
    void everyLibraryJarCarriesItsVersion() {
        String version = AuthzReport.class.getPackage().getImplementationVersion();

        assertThat(version).matches("\\d+\\.\\d+\\.\\d+(-.+)?");
        assertThat(JsonReport.class.getPackage().getImplementationVersion()).isEqualTo(version);
        assertThat(AuthzAnalyzer.class.getPackage().getImplementationVersion()).isEqualTo(version);
    }
}
