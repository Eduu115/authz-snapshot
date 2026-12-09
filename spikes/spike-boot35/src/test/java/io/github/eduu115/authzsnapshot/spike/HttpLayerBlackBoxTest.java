package io.github.eduu115.authzsnapshot.spike;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.spike.Spike.Ep;
import io.github.eduu115.authzsnapshot.spike.Spike.Oracle;
import io.github.eduu115.authzsnapshot.spike.Spike.Subject;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.test.web.servlet.MockMvc;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Technique 2: call AuthorizationFilter#getAuthorizationManager().authorize(...) with a synthetic Authentication.
 *
 * <p>Comparison design. The MockMvc oracle (sentinel, HTTP 299 / 401 / 403) sees the AND of the HTTP and the
 * method layer, so 401/403 is only conclusive for the HTTP layer when no method security applies. To get an exact
 * HTTP-layer ground truth for EVERY endpoint we use the {@code EntryProbe} aspect (runs before any security
 * interceptor): "probe reached" means the filter chain let the request through, i.e. the HTTP layer granted.
 * Three checks per endpoint x subject:
 * <ol>
 *   <li>blackbox == hand-written HTTP expectation;</li>
 *   <li>blackbox == "request reached the controller proxy" in MockMvc (exact, all controller endpoints);</li>
 *   <li>sentinel status consistent: HTTP denied implies 401/403; endpoints WITHOUT method security: sentinel
 *       status equals the blackbox result (actuator: 200 vs 401/403).</li>
 * </ol>
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(SentinelOracleConfig.class)
class HttpLayerBlackBoxTest {

    @Autowired
    FilterChainProxy fcp;

    @Autowired
    MockMvc mvc;

    static boolean httpGranted(FilterChainProxy fcp, Ep ep, Subject s) {
        return httpGranted(fcp, Spike.syntheticRequest(ep), ep, s);
    }

    static boolean httpGranted(FilterChainProxy fcp, MockHttpServletRequest request, Ep ep, Subject s) {
        SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, request);
        assertThat(chain).isNotNull();
        List<AuthorizationFilter> filters = new ArrayList<>();
        for (var f : chain.getFilters()) {
            if (f instanceof AuthorizationFilter af) {
                filters.add(af);
            }
        }
        assertThat(filters).as("%s: AuthorizationFilter present", ep).hasSize(1);
        boolean granted = true;
        for (AuthorizationFilter af : filters) {
            AuthorizationManager<HttpServletRequest> manager = af.getAuthorizationManager();
            AuthorizationResult result = manager.authorize(Spike.supplier(s.synthetic()), request);
            granted &= result == null || result.isGranted(); // null == abstain == granted, like the filter
        }
        return granted;
    }

    @Test
    void blackBoxEqualsMockMvcForEveryEndpointAndSubject() throws Exception {
        for (Ep ep : Spike.ENDPOINTS) {
            String expected = Spike.HTTP_EXPECTED.get(ep.toString());
            for (int i = 0; i < Spike.ORDER.length; i++) {
                Subject s = Spike.ORDER[i];
                boolean bb = httpGranted(fcp, ep, s);

                SentinelOracleConfig.REACHED_PROXY.set(false);
                int status = mvc.perform(Spike.mockMvcRequest(ep).with(s.mockMvcUser()))
                        .andReturn().getResponse().getStatus();
                boolean reached = SentinelOracleConfig.REACHED_PROXY.get();
                Oracle o = Oracle.of(status, ep.controller());
                Spike.obs("2", ep + " as " + s + ": blackbox=" + (bb ? "G" : "D") + " mockmvc=" + status
                        + " reachedController=" + reached);

                assertThat(bb).as("%s as %s vs hand-written", ep, s).isEqualTo(expected.charAt(i) == 'G');
                if (ep.controller()) {
                    assertThat(bb).as("%s as %s vs reached-proxy", ep, s).isEqualTo(reached);
                }
                if (!bb) {
                    assertThat(o).as("%s as %s: HTTP denial must surface as 401/403", ep, s).isEqualTo(Oracle.DENIED);
                }
                if (!ep.methodSecured()) {
                    assertThat(bb ? Oracle.GRANTED : Oracle.DENIED).as("%s as %s vs sentinel", ep, s).isEqualTo(o);
                }
            }
        }
    }

    /** Same comparison, but the synthetic request spells the path like Tomcat does for a "/" mapping. */
    @Test
    void blackBoxWorksWithContainerStyleServletPath() {
        for (Ep ep : Spike.ENDPOINTS) {
            String expected = Spike.HTTP_EXPECTED.get(ep.toString());
            for (int i = 0; i < Spike.ORDER.length; i++) {
                Subject s = Spike.ORDER[i];
                MockHttpServletRequest r = Spike.syntheticRequest(ep, "", "", Spike.Form.FULL_SERVLET_PATH);
                assertThat(httpGranted(fcp, r, ep, s)).as("%s as %s", ep, s).isEqualTo(expected.charAt(i) == 'G');
            }
        }
    }

    /**
     * Same comparison, with the attribute MockMvc sets on its requests. In 6.5 that attribute switches the
     * Deferred matchers from Ant to Mvc matching. Recorded to show Ant and Mvc agree on this app.
     */
    @Test
    void blackBoxWithMockMvcAttributeForcesMvcMatchers() {
        for (Ep ep : Spike.ENDPOINTS) {
            String expected = Spike.HTTP_EXPECTED.get(ep.toString());
            for (int i = 0; i < Spike.ORDER.length; i++) {
                Subject s = Spike.ORDER[i];
                MockHttpServletRequest r = Spike.syntheticRequest(ep);
                r.setAttribute("org.springframework.test.web.servlet.MockMvc.MVC_RESULT_ATTRIBUTE", new Object());
                assertThat(httpGranted(fcp, r, ep, s)).as("%s as %s", ep, s).isEqualTo(expected.charAt(i) == 'G');
            }
        }
    }

    /**
     * DOCUMENTED FAILURE of the naive request: servletPath="" and pathInfo=null. In 6.5 AntPathRequestMatcher
     * reads servletPath+pathInfo (not requestURI), so no rule matches and evaluation silently falls through to
     * the last rule (anyRequest().authenticated()). permitAll endpoints are therefore reported as denied for
     * anonymous, with no exception and no warning.
     */
    @Test
    void naiveRequestWithoutPathInfoSilentlyGivesWrongAnswers_documentsFailure() {
        Ep hello = Spike.ENDPOINTS.get(0);
        MockHttpServletRequest r = Spike.syntheticRequest(hello, "", "", Spike.Form.NO_PATH_INFO);
        boolean granted = httpGranted(fcp, r, hello, Subject.ANONYMOUS);
        Spike.obs("2", "naive NO_PATH_INFO: GET /public/hello as ANONYMOUS blackbox granted=" + granted
                + " (truth: true)");
        assertThat(granted).as("observed wrong answer").isFalse();
    }
}
