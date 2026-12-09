package io.github.eduu115.authzsnapshot.spike;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.spike.Spike.Ep;
import io.github.eduu115.authzsnapshot.spike.Spike.Subject;
import io.github.eduu115.authzsnapshot.spike.config.ChainMarkerFilter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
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
            MockHttpServletRequest r = Spike.syntheticRequest(ep, "", "/app");
            SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, r);
            String synth = chain == null ? null : SyntheticRequestChainMatchingTest.nameOf(chain);
            String real = realChain(ep);
            Spike.obs("1-servletPath", ep + " synthetic(servletPath=/app,pathInfo=path) chain=" + synth);
            assertThat(synth).as("%s synthetic vs real", ep).isEqualTo(real);
        }
    }

    @Test
    void naiveSyntheticRequestWithoutServletPathSelectsTheWrongChain_documentsFailure() {
        // requestURI carries /app but servletPath is empty. OBSERVED (documented failure of the naive form):
        // every endpoint, including /admin/stats, lands on the "default" chain, i.e. /admin/stats is
        // silently matched to the wrong chain. A synthetic request MUST carry servletPath + pathInfo.
        for (Ep ep : Spike.ENDPOINTS) {
            MockHttpServletRequest r = Spike.syntheticRequest(ep, "", "");
            r.setRequestURI("/app" + ep.path());
            SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, r);
            Spike.obs("1-servletPath", ep + " naive(servletPath empty, uri has /app) chain="
                    + (chain == null ? null : SyntheticRequestChainMatchingTest.nameOf(chain)));
            assertThat(SyntheticRequestChainMatchingTest.nameOf(chain)).as(ep.toString()).isEqualTo("default");
        }
    }
}
