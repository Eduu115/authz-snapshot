package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.EndpointSource;
import io.github.eduu115.authzsnapshot.servlet.discovery.DiscoveredEndpoint;
import io.github.eduu115.authzsnapshot.servlet.discovery.EndpointDiscovery;
import io.github.eduu115.authzsnapshot.servlet.discovery.SyntheticRequestFactory;
import java.io.IOException;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Endpoint discovery against the golden app: the rows (method, path, handler) must be exactly the rows of the hand
 * written {@code expected/authz-snapshot.md}. Runs on Spring Boot 3.5 and 4, where the actuator classes live in
 * different packages.
 */
@SpringBootTest
class GoldenEndpointDiscoveryTest {

    @Autowired
    ApplicationContext context;

    @Autowired
    FilterChainProxy filterChainProxy;

    private List<DiscoveredEndpoint> discover() {
        return new EndpointDiscovery(context).discover();
    }

    private static String describe(String method, String path, String handler) {
        return method + " " + path + " | " + handler;
    }

    @Test
    void discoveredRowsAreExactlyTheRowsOfTheExpectedSnapshot() throws IOException {
        List<String> expected = ExpectedSnapshot.parse(ExpectedSnapshot.defaultFile()).rows.stream()
                .map(row -> describe(row.method(), row.path(), row.handler()))
                .toList();

        List<String> actual = discover().stream()
                .map(d -> describe(d.endpoint().method().name(), d.endpoint().path(), d.endpoint().handler()))
                .toList();

        assertThat(actual).containsExactlyElementsOf(expected);
    }

    @Test
    void noRowCarriesConditionsOrNeedsReview() {
        assertThat(discover()).allSatisfy(d -> {
            assertThat(d.endpoint().conditions()).as(d.endpoint().key()).isEmpty();
            assertThat(d.reviewReason()).as(d.endpoint().key()).isNull();
            assertThat(d.samplePath()).as(d.endpoint().key()).isNotNull();
        });
    }

    @Test
    void actuatorRowsAreActuatorAndTheRestAreMvc() {
        for (DiscoveredEndpoint d : discover()) {
            boolean actuatorHandler = d.endpoint().handler().startsWith("actuator:");
            EndpointSource expected = actuatorHandler ? EndpointSource.ACTUATOR : EndpointSource.MVC;
            assertThat(d.endpoint().source()).as(d.endpoint().key()).isEqualTo(expected);
        }
        assertThat(discover())
                .filteredOn(d -> d.endpoint().source() == EndpointSource.ACTUATOR)
                .extracting(d -> d.endpoint().key())
                .containsExactly(
                        "GET /actuator", "GET /actuator/beans", "GET /actuator/health", "GET /actuator/health/**");
    }

    @Test
    void errorControllerAndImplicitMethodsAreNotListed() {
        assertThat(discover())
                .noneMatch(d -> d.endpoint().path().equals("/error"))
                .noneMatch(d -> d.endpoint().handler().contains("BasicErrorController"))
                .noneMatch(d -> d.endpoint().method().name().equals("HEAD"))
                .noneMatch(d -> d.endpoint().method().name().equals("OPTIONS"));
    }

    @Test
    void samplePathsFollowTheSpecConventions() {
        // SPEC.md: path variables and a trailing /** are sampled as 1 (the golden ids are all Long).
        assertThat(samplePath("GET /api/items/{id}")).isEqualTo("/api/items/1");
        assertThat(samplePath("GET /api/items/{id}/progress")).isEqualTo("/api/items/1/progress");
        assertThat(samplePath("GET /actuator/health/**")).isEqualTo("/actuator/health/1");
        assertThat(samplePath("GET /actuator")).isEqualTo("/actuator");
        assertThat(samplePath("GET /api/items")).isEqualTo("/api/items");
    }

    @Test
    void syntheticRequestsSelectTheChainsTheSpecDescribes() {
        // SPEC.md: c1 is the web.ignoring() chain, c2 is /admin/**, c3 is the default chain.
        SyntheticRequestFactory factory = new SyntheticRequestFactory(context);
        assertThat(factory.servletPrefix()).isEmpty();

        assertThat(chainOf(factory, "GET /ignored/ping")).isEqualTo(0);
        assertThat(chainOf(factory, "GET /admin/stats")).isEqualTo(1);
        assertThat(chainOf(factory, "GET /api/items/{id}")).isEqualTo(2);
        assertThat(chainOf(factory, "GET /actuator/health/**")).isEqualTo(2);
    }

    private String samplePath(String key) {
        return find(key).samplePath();
    }

    private int chainOf(SyntheticRequestFactory factory, String key) {
        MockHttpServletRequest request = factory.create(find(key));
        List<SecurityFilterChain> chains = filterChainProxy.getFilterChains();
        for (int i = 0; i < chains.size(); i++) {
            if (chains.get(i).matches(request)) {
                return i;
            }
        }
        return -1;
    }

    private DiscoveredEndpoint find(String key) {
        Optional<DiscoveredEndpoint> row =
                discover().stream().filter(d -> d.endpoint().key().equals(key)).findFirst();
        assertThat(row).as("row " + key).isPresent();
        return row.get();
    }
}
