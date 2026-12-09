package io.github.eduu115.authzsnapshot.spike;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.spike.Spike.Ep;
import io.github.eduu115.authzsnapshot.spike.Spike.Subject;
import io.github.eduu115.authzsnapshot.spike.config.ChainMarkerFilter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** Technique 1, variant with spring.mvc.servlet.path=/app. Records what happens; see M1-RESULTS.md. */
@SpringBootTest
@AutoConfigureMockMvc
@Import(SentinelOracleConfig.class)
@TestPropertySource(properties = "spring.mvc.servlet.path=/app")
class ServletPathChainMatchingTest {

    @Autowired
    FilterChainProxy fcp;

    @Autowired
    MockMvc mvc;

    /** What a real request through MockMvc (servletPath=/app, pathInfo=path) experiences. */
    String realChain(Ep ep) throws Exception {
        var req = Spike.mockMvcRequest(new Ep(ep.method(), "/app" + ep.path(), null, false, false))
                .servletPath("/app").with(Subject.ADMIN.mockMvcUser());
        var res = mvc.perform(req).andReturn().getResponse();
        Spike.obs("1-servletPath", ep + " real: status=" + res.getStatus() + " chain=" + res.getHeader(ChainMarkerFilter.HEADER));
        return res.getHeader(ChainMarkerFilter.HEADER);
    }

    @Test
    void faithfulSyntheticRequestWithServletPathSelectsTheRealChain() throws Exception {
        for (Ep ep : Spike.ENDPOINTS) {
            MockHttpServletRequest r = Spike.syntheticRequest(ep, "", "/app", Spike.Form.PATH_INFO);
            SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, r);
            String synth = chain == null ? null : SyntheticRequestChainMatchingTest.nameOf(chain);
            String real = realChain(ep);
            Spike.obs("1-servletPath", ep + " synthetic(servletPath=/app,pathInfo=path) chain=" + synth);
            assertThat(synth).as("%s synthetic vs real", ep).isEqualTo(real);
            assertThat(synth).as("%s hand-written", ep).isEqualTo(ep.expectedChain());
        }
    }

    @Test
    void servletPathMustCarryThePrefix_otherFormsAreRecorded() {
        for (Spike.Form form : Spike.Form.values()) {
            for (Ep ep : Spike.ENDPOINTS) {
                // requestURI always carries /app. Forms differ in servletPath/pathInfo.
                MockHttpServletRequest r = Spike.syntheticRequest(ep, "", "/app", form);
                SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, r);
                Spike.obs("1-servletPath", ep + " form=" + form + " chain="
                        + (chain == null ? null : SyntheticRequestChainMatchingTest.nameOf(chain)));
            }
        }
        // Empty servletPath although the URI has /app (what the root-mapping recipe would produce).
        for (Ep ep : Spike.ENDPOINTS) {
            MockHttpServletRequest r = Spike.syntheticRequest(ep);
            r.setRequestURI("/app" + ep.path());
            SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, r);
            Spike.obs("1-servletPath", ep + " form=EMPTY_SERVLET_PATH_URI_HAS_APP chain="
                    + (chain == null ? null : SyntheticRequestChainMatchingTest.nameOf(chain)));
        }
    }

    @Test
    void requestWithoutThePrefixAtAll_selectsTheWrongChainInSecurity70_documentsFailure() {
        // URI and servletPath both WITHOUT /app, although the app is configured with spring.mvc.servlet.path=/app.
        // OBSERVED in 7.0: /admin/stats is matched by the default chain (wrong). The PathPatternRequestMatcher
        // is built with the servlet path as base path, so the request URI MUST contain the prefix.
        for (Ep ep : Spike.ENDPOINTS) {
            MockHttpServletRequest r = Spike.syntheticRequest(ep);
            SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, r);
            Spike.obs("1-servletPath", ep + " form=NO_PREFIX_AT_ALL chain="
                    + (chain == null ? null : SyntheticRequestChainMatchingTest.nameOf(chain)));
            if (ep.path().startsWith("/admin")) {
                assertThat(SyntheticRequestChainMatchingTest.nameOf(chain)).as("observed wrong chain").isEqualTo("default");
            }
        }
    }
}
