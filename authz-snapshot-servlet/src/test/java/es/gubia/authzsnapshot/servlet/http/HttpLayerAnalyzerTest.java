package es.gubia.authzsnapshot.servlet.http;

import static es.gubia.authzsnapshot.servlet.http.TestRequests.SUBJECTS;
import static es.gubia.authzsnapshot.servlet.http.TestRequests.cells;
import static es.gubia.authzsnapshot.servlet.http.TestRequests.request;
import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.ServletContext;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockServletContext;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/**
 * The expectations are written by hand from {@link FullSecurityConfig}, never copied from the analyzer output. Subject
 * order in every string: anon, auth, ROLE_ADMIN, ROLE_STUDENT, ROLE_TEACHER, SCOPE_x.
 */
class HttpLayerAnalyzerTest {

    static AnnotationConfigWebApplicationContext context;
    static ServletContext servletContext;

    @BeforeAll
    static void startContext() {
        context = TestContexts.create(FullSecurityConfig.class);
        servletContext = context.getServletContext();
    }

    @AfterAll
    static void closeContext() {
        context.close();
    }

    private HttpLayerResult evaluate(String method, String path) {
        return new HttpLayerAnalyzer(context).evaluate(request(servletContext, method, path), SUBJECTS);
    }

    private void expect(String method, String path, String explanation, String cells) {
        HttpLayerResult result = evaluate(method, path);
        assertThat(result.explanation())
                .as("explanation of %s %s", method, path)
                .isEqualTo(explanation);
        assertThat(cells(result)).as("cells of %s %s", method, path).isEqualTo(cells);
        assertThat(result.secured()).isTrue();
    }

    // --- chain selection ---------------------------------------------------------------------------------------

    @Test
    void webIgnoringChainAllowsEveryoneAndIsNotSecured() {
        HttpLayerResult result = evaluate("GET", "/ignored/ping");

        assertThat(result.explanation()).isEqualTo("http c1 no filters (web.ignoring)");
        assertThat(cells(result)).isEqualTo("✓✓✓✓✓✓");
        assertThat(result.secured()).isFalse();
    }

    @Test
    void securityMatcherChainIsSelectedBeforeTheDefaultOne() {
        expect("GET", "/admin/stats", "http c2 any request hasAnyAuthority(ROLE_ADMIN)", "✗✗✓✗✗✗");
    }

    @Test
    void defaultChainTakesEverythingElse() {
        expect("GET", "/other/thing", "http c3 any request authenticated", "✗✓✓✓✓✓");
    }

    // --- every rule kind ---------------------------------------------------------------------------------------

    @Test
    void permitAll() {
        expect("GET", "/public/hello", "http c3 /public/** permitAll", "✓✓✓✓✓✓");
    }

    @Test
    void denyAll() {
        expect("GET", "/locked/x", "http c3 /locked/** denyAll", "✗✗✗✗✗✗");
    }

    @Test
    void authenticatedIsFalseForAnonymousOnly() {
        expect("GET", "/me/x", "http c3 /me/** authenticated", "✗✓✓✓✓✓");
    }

    @Test
    void fullyAuthenticated() {
        expect("GET", "/fully/x", "http c3 /fully/** fullyAuthenticated", "✗✓✓✓✓✓");
    }

    @Test
    void anonymousIsAllowedForAnonymousOnly() {
        expect("GET", "/anon/x", "http c3 /anon/** anonymous", "✓✗✗✗✗✗");
    }

    @Test
    void rememberMeIsNeverTrueForTheSyntheticCallers() {
        expect("GET", "/rm/x", "http c3 /rm/** rememberMe", "✗✗✗✗✗✗");
    }

    @Test
    void hasAnyRoleIsSortedPrefixedAndAppliesTheRoleHierarchy() {
        // ADMIN > TEACHER > STUDENT. Required: TEACHER or ADMIN. STUDENT is below both.
        expect("GET", "/staff/x", "http c3 /staff/** hasAnyAuthority(ROLE_ADMIN, ROLE_TEACHER)", "✗✗✓✗✓✗");
    }

    @Test
    void hasAuthorityHasNoPrefix() {
        expect("GET", "/scope/x", "http c3 /scope/** hasAnyAuthority(SCOPE_x)", "✗✗✗✗✗✓");
    }

    @Test
    void roleHierarchyOfTheManagerGivesAdminTheTeacherRole() {
        expect("GET", "/team/x", "http c3 /team/** hasAnyAuthority(ROLE_TEACHER)", "✗✗✓✗✓✗");
    }

    @Test
    void methodSpecificRuleOnlyMatchesItsMethod() {
        expect("POST", "/post/x", "http c3 POST /post/** hasAnyAuthority(ROLE_ADMIN)", "✗✗✓✗✗✗");
        // GET falls through to anyRequest().authenticated().
        expect("GET", "/post/x", "http c3 any request authenticated", "✗✓✓✓✓✓");
    }

    @Test
    void webExpressionWithRequestDependentTermIsConditionalExceptWhereCertain() {
        // hasRole('ADMIN') or request.method == 'GET': ADMIN is certain, the rest depends on the request.
        expect("GET", "/expr/x", "http c3 /expr/** expr(hasRole('ADMIN') or request.method == 'GET')", "??✓???");
    }

    @Test
    void webExpressionUsesTheRoleHierarchyOfItsOwnHandler() {
        expect("GET", "/expr2/x", "http c3 /expr2/** expr(hasRole('STUDENT'))", "✗✗✓✓✓✗");
    }

    @Test
    void ipAddressIsConditional() {
        expect("GET", "/ip/x", "http c3 /ip/** custom(IpAddressAuthorizationManager)", "??????");
    }

    @Test
    void lambdaManagerIsConditional() {
        expect("GET", "/custom/x", "http c3 /custom/** custom(lambda)", "??????");
    }

    @Test
    void managerThatThrowsIsReviewAndWarned() {
        HttpLayerAnalyzer analyzer = new HttpLayerAnalyzer(context);
        HttpLayerResult result = analyzer.evaluate(request(servletContext, "GET", "/boom/x"), SUBJECTS);

        assertThat(cells(result)).isEqualTo("!!!!!!");
        assertThat(result.explanation()).isEqualTo("http c3 /boom/** custom(lambda)");
        assertThat(analyzer.warnings()).anyMatch(w -> w.contains("threw") && w.contains("boom"));
    }

    // --- model: rules, authorities, filters --------------------------------------------------------------------

    @Test
    void rulesAreListedInChainOrderAndRuleOrder() {
        var rules = new HttpLayerAnalyzer(context).rules();

        assertThat(rules).extracting(HttpRule::label).startsWith("c2#1", "c3#1", "c3#2");
        assertThat(rules).hasSize(1 + 16);
        assertThat(rules.get(0)).isEqualTo(new HttpRule(2, 1, "any request", "hasAnyAuthority(ROLE_ADMIN)"));
        assertThat(rules.get(1)).isEqualTo(new HttpRule(3, 1, "/public/**", "permitAll"));
        assertThat(rules.get(14)).isEqualTo(new HttpRule(3, 14, "POST /post/**", "hasAnyAuthority(ROLE_ADMIN)"));
        assertThat(rules.get(16)).isEqualTo(new HttpRule(3, 16, "any request", "authenticated"));
    }

    @Test
    void referencedAuthoritiesCarryThePrefixAndComeFromWebExpressionsToo() {
        // c2 hasRole(ADMIN); staff TEACHER+ADMIN; scope; expr ADMIN; expr2 STUDENT; post ADMIN; team TEACHER.
        assertThat(new HttpLayerAnalyzer(context).referencedAuthorities())
                .containsExactly("ROLE_ADMIN", "ROLE_STUDENT", "ROLE_TEACHER", "SCOPE_x");
    }

    @Test
    void customFiltersAreSimpleNamesInChainOrderWithoutDuplicates() {
        // c2 has TraceFilter and AuditFilter, c3 has AuditFilter again. Spring's own filters are not listed.
        assertThat(new HttpLayerAnalyzer(context).customFilters()).containsExactly("TraceFilter", "AuditFilter");
    }

    @Test
    void springProjectFiltersAreNotCustomButApplicationsUnderOrgSpringframeworkAre() {
        assertThat(HttpLayerAnalyzer.isSpringFilter("org.springframework.security.web.csrf.CsrfFilter"))
                .isTrue();
        assertThat(HttpLayerAnalyzer.isSpringFilter("org.springframework.web.filter.CorsFilter"))
                .isTrue();
        assertThat(HttpLayerAnalyzer.isSpringFilter("org.springframework.session.web.http.SessionRepositoryFilter"))
                .isTrue();
        assertThat(HttpLayerAnalyzer.isSpringFilter("org.springframework.samples.petclinic.web.TenantFilter"))
                .isFalse();
        assertThat(HttpLayerAnalyzer.isSpringFilter("com.example.AuditFilter")).isFalse();
    }

    @Test
    void healthyAnalysisHasNoWarnings() {
        HttpLayerAnalyzer analyzer = new HttpLayerAnalyzer(context);
        analyzer.evaluate(request(servletContext, "GET", "/public/hello"), SUBJECTS);

        assertThat(analyzer.warnings()).isEmpty();
    }

    // --- the request's ServletContext --------------------------------------------------------------------------

    @Test
    void theApplicationsServletContextGivesTheSameAnswersAsAFreshOne() {
        // Security 6.5 resolves requestMatchers(...) per ServletContext of the request (Mvc or Ant). Both choices must
        // agree on this application; a fresh MockServletContext is what MockHttpServletRequest creates by default.
        for (String path : new String[] {"/public/hello", "/admin/stats", "/team/x", "/other/thing", "/ignored/ping"}) {
            MockHttpServletRequest fresh = request(new MockServletContext(), "GET", path);
            HttpLayerResult own = evaluate("GET", path);
            HttpLayerResult other = new HttpLayerAnalyzer(context).evaluate(fresh, SUBJECTS);
            assertThat(other.explanation()).as(path).isEqualTo(own.explanation());
            assertThat(cells(other)).as(path).isEqualTo(cells(own));
        }
    }
}
