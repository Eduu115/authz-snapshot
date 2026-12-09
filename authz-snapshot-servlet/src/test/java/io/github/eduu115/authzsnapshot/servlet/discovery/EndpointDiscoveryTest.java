package io.github.eduu115.authzsnapshot.servlet.discovery;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.EndpointSource;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.support.AopUtils;
import org.springframework.context.ConfigurableApplicationContext;

class EndpointDiscoveryTest {

    ConfigurableApplicationContext context;
    List<DiscoveredEndpoint> discovered;

    @BeforeEach
    void discover() {
        context = TestContexts.web(DiscoveryFixtures.WebConfig.class, Map.of());
        discovered = new EndpointDiscovery(context).discover();
    }

    @AfterEach
    void close() {
        context.close();
    }

    private Optional<DiscoveredEndpoint> find(HttpMethod method, String path) {
        return discovered.stream()
                .filter(d ->
                        d.endpoint().method() == method && d.endpoint().path().equals(path))
                .findFirst();
    }

    private DiscoveredEndpoint get(HttpMethod method, String path) {
        return find(method, path).orElseThrow(() -> new AssertionError("no row for " + method + " " + path));
    }

    private List<HttpMethod> methodsOf(String path) {
        return discovered.stream()
                .filter(d -> d.endpoint().path().equals(path))
                .map(d -> d.endpoint().method())
                .toList();
    }

    @Test
    void emptyMethodSetBecomesTheFiveWriteAndReadMethodsAsSeparateRows() {
        assertThat(methodsOf("/any"))
                .containsExactly(HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE);
    }

    @Test
    void onlyDeclaredMethodsGetRowsAndNoImplicitHeadOrOptionsAppears() {
        // /declared lists GET, HEAD and OPTIONS explicitly, so exactly those three exist.
        assertThat(methodsOf("/declared")).containsExactly(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);
        // /api/items/{id} declares only GET: Spring answers HEAD and OPTIONS implicitly, we add no rows.
        assertThat(methodsOf("/api/items/{id}")).containsExactly(HttpMethod.GET);
        assertThat(methodsOf("/any")).doesNotContain(HttpMethod.HEAD, HttpMethod.OPTIONS);
    }

    @Test
    void pathVariablesAreFilledFromTheParameterType() {
        assertThat(get(HttpMethod.GET, "/api/items/{id}").samplePath()).isEqualTo("/api/items/1");
        assertThat(get(HttpMethod.GET, "/api/items/primitive/{count}").samplePath())
                .isEqualTo("/api/items/primitive/1");
        assertThat(get(HttpMethod.GET, "/api/items/uuid/{uuid}").samplePath())
                .isEqualTo("/api/items/uuid/00000000-0000-0000-0000-000000000001");
        assertThat(get(HttpMethod.GET, "/api/items/name/{name}").samplePath()).isEqualTo("/api/items/name/x");
        assertThat(get(HttpMethod.GET, "/api/items/{id}/parts/{partId}").samplePath())
                .isEqualTo("/api/items/1/parts/00000000-0000-0000-0000-000000000001");
    }

    @Test
    void wildcardsAreFilledWithValuesThePatternAccepts() {
        assertThat(get(HttpMethod.GET, "/api/items/files/**").samplePath()).isEqualTo("/api/items/files/1");
        assertThat(get(HttpMethod.GET, "/api/items/rest/{*path}").samplePath()).isEqualTo("/api/items/rest/x");
        assertThat(get(HttpMethod.GET, "/api/items/a*b/x?z").samplePath()).isEqualTo("/api/items/axb/xxz");
    }

    @Test
    void aRegexVariableGetsAValueThatMatchesTheRegex() {
        // [A-Z]{3} rejects the usual "x", so a generated value that fits is used.
        assertThat(get(HttpMethod.GET, "/api/items/code/{code:[A-Z]{3}}").samplePath())
                .isEqualTo("/api/items/code/ABC");
        // \d+ accepts the number that the Long parameter type asks for.
        assertThat(get(HttpMethod.GET, "/api/items/{id:\\d+}/regex-number").samplePath())
                .isEqualTo("/api/items/1/regex-number");
    }

    @Test
    void aRegexNoSampleSatisfiesNeedsReview() {
        DiscoveredEndpoint row = get(HttpMethod.GET, "/api/items/odd/{value:zzz\\d}");

        assertThat(row.samplePath()).isNull();
        assertThat(row.reviewReason()).contains("{value}").contains("zzz\\d");
    }

    @Test
    void theErrorControllerIsExcluded() {
        assertThat(discovered).noneMatch(d -> d.endpoint().path().equals("/error"));
        assertThat(discovered).noneMatch(d -> d.endpoint().handler().startsWith("BasicErrorController"));
    }

    @Test
    void everyHandlerMappingBeanIsWalked() {
        DiscoveredEndpoint row = get(HttpMethod.GET, "/second/mapping");

        assertThat(row.endpoint().handler()).isEqualTo("UnmarkedController#second");
        assertThat(row.endpoint().source()).isEqualTo(EndpointSource.MVC);
    }

    @Test
    void handlerLabelsUseTheUserClassNotTheProxyClass() {
        Object bean = context.getBean(DiscoveryFixtures.SecuredController.class);
        assertThat(AopUtils.isCglibProxy(bean))
                .as("the controller is really proxied")
                .isTrue();

        DiscoveredEndpoint row = get(HttpMethod.GET, "/secured/hello");

        assertThat(row.endpoint().handler()).isEqualTo("SecuredController#hello");
        assertThat(row.handlerMethod().getBeanType()).isEqualTo(DiscoveryFixtures.SecuredController.class);
    }

    @Test
    void anEmptyPatternBecomesTheRootPath() {
        assertThat(get(HttpMethod.POST, "/").samplePath()).isEqualTo("/");
    }

    @Test
    void mappingsThatShareMethodAndPathAreToldApartByTheirConditions() {
        List<Endpoint> rows = discovered.stream()
                .map(DiscoveredEndpoint::endpoint)
                .filter(e -> e.path().equals("/negotiated"))
                .toList();

        assertThat(rows)
                .extracting(Endpoint::key)
                .containsExactly(
                        "GET /negotiated [produces=application/json]", "GET /negotiated [produces=text/plain]");
        assertThat(rows)
                .extracting(Endpoint::handler)
                .containsExactly("MethodSetController#json", "MethodSetController#plain");
    }

    @Test
    void rowsWithoutAClashHaveNoConditions() {
        assertThat(discovered)
                .filteredOn(d -> d.endpoint().path().equals("/any"))
                .allMatch(d -> d.endpoint().conditions().isEmpty());
    }

    @Test
    void resultIsSortedLikeTheMatrixAndKeysAreUnique() {
        List<Endpoint> endpoints =
                discovered.stream().map(DiscoveredEndpoint::endpoint).toList();

        assertThat(endpoints).isSorted();
        List<String> keys =
                new ArrayList<>(endpoints.stream().map(Endpoint::key).toList());
        assertThat(new HashSet<>(keys)).hasSameSizeAs(keys);
    }

    @Test
    void discoveringTwiceGivesTheSameResult() {
        assertThat(new EndpointDiscovery(context).discover()).isEqualTo(discovered);
    }

    @Test
    void routerFunctionsAreListedForReviewWithoutAHandlerMethod() {
        DiscoveredEndpoint hello = get(HttpMethod.GET, "/rf/hello");
        DiscoveredEndpoint nested = get(HttpMethod.POST, "/rf/nested/items/{id}");

        for (DiscoveredEndpoint row : List.of(hello, nested)) {
            assertThat(row.endpoint().source()).isEqualTo(EndpointSource.ROUTER_FUNCTION);
            assertThat(row.endpoint().handler()).isEqualTo("-");
            assertThat(row.handlerMethod()).isNull();
            assertThat(row.reviewReason()).isNotBlank();
        }
        assertThat(hello.samplePath()).isEqualTo("/rf/hello");
        assertThat(nested.samplePath()).isEqualTo("/rf/nested/items/x");
        assertThat(methodsOf("/rf/hello")).containsExactly(HttpMethod.GET);
    }

    @Test
    void controllerRowsAreMvcRowsWithAHandlerMethod() {
        DiscoveredEndpoint row = get(HttpMethod.GET, "/api/items/{id}");

        assertThat(row.endpoint().source()).isEqualTo(EndpointSource.MVC);
        assertThat(row.handlerMethod().getMethod().getName()).isEqualTo("byLong");
        assertThat(row.reviewReason()).isNull();
    }
}
