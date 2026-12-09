package io.github.eduu115.authzsnapshot.spike;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.spike.Spike.Ep;
import io.github.eduu115.authzsnapshot.spike.Spike.Subject;
import io.github.eduu115.authzsnapshot.spike.config.ChainMarkerFilter;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;

/** Technique 1: pick the security chain with a synthetic request, exactly like FilterChainProxy does. */
@SpringBootTest
@AutoConfigureMockMvc
@Import(SentinelOracleConfig.class)
class SyntheticRequestChainMatchingTest {

    @Autowired
    FilterChainProxy fcp;

    @Autowired
    MockMvc mvc;

    static String nameOf(SecurityFilterChain chain) {
        return chain.getFilters().stream().filter(ChainMarkerFilter.class::isInstance)
                .map(f -> ((ChainMarkerFilter) f).getName()).findFirst().orElse("<no marker>");
    }

    /** First chain whose matches() is true, which is what FilterChainProxy#getFirstFilterChain does. */
    static SecurityFilterChain select(FilterChainProxy fcp, HttpServletRequest request) {
        for (SecurityFilterChain chain : fcp.getFilterChains()) {
            if (chain.matches(request)) {
                return chain;
            }
        }
        return null;
    }

    @Test
    void chainsAreInTheExpectedOrder() {
        assertThat(fcp.getFilterChains()).extracting(SyntheticRequestChainMatchingTest::nameOf)
                .containsExactly("admin", "default");
    }

    @Test
    void syntheticSelectionEqualsTheChainRealRequestsUse() throws Exception {
        for (Ep ep : Spike.ENDPOINTS) {
            MockHttpServletRequest synthetic = Spike.syntheticRequest(ep);
            SecurityFilterChain chain = select(fcp, synthetic);
            assertThat(chain).as("%s: some chain must match", ep).isNotNull();
            String syntheticName = nameOf(chain);
            String realName = mvc.perform(Spike.mockMvcRequest(ep).with(Subject.ADMIN.mockMvcUser()))
                    .andReturn().getResponse().getHeader(ChainMarkerFilter.HEADER);
            Spike.obs("1", ep + " synthetic chain=" + syntheticName + " real chain=" + realName);
            assertThat(syntheticName).as("%s synthetic vs real", ep).isEqualTo(realName);
            assertThat(syntheticName).as("%s hand-written expectation", ep).isEqualTo(ep.expectedChain());
        }
    }

    @Test
    void syntheticRequestIsNeverDispatchedToAController() {
        // Chain selection only evaluates matchers; it must not run any filter or controller.
        for (Ep ep : Spike.ENDPOINTS) {
            select(fcp, Spike.syntheticRequest(ep));
        }
        assertThat(io.github.eduu115.authzsnapshot.spike.web.ControllerBodyProbe.EXECUTIONS.get()).isZero();
    }
}
