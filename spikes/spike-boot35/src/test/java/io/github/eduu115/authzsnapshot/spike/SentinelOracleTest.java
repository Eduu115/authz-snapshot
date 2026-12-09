package io.github.eduu115.authzsnapshot.spike;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.spike.Spike.Ep;
import io.github.eduu115.authzsnapshot.spike.Spike.Oracle;
import io.github.eduu115.authzsnapshot.spike.Spike.Subject;
import io.github.eduu115.authzsnapshot.spike.web.ControllerBodyProbe;
import io.github.eduu115.authzsnapshot.spike.web.ItemController;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.Advisor;
import org.springframework.aop.framework.Advised;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.core.Ordered;
import org.springframework.security.authorization.method.AuthorizationAdvisor;
import org.springframework.security.authorization.method.AuthorizationInterceptorsOrder;
import org.springframework.test.web.servlet.MockMvc;

/** Technique 5: the sentinel advice is the oracle (299 = granted, 401/403 = denied). */
@SpringBootTest
@AutoConfigureMockMvc
@Import(SentinelOracleConfig.class)
class SentinelOracleTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    ApplicationContext ctx;

    @BeforeEach
    void reset() {
        ControllerBodyProbe.EXECUTIONS.set(0);
    }

    @Test
    void sentinelGives299WhenGrantedAnd401Or403WhenDenied_andNoControllerBodyRuns() throws Exception {
        for (Ep ep : Spike.ENDPOINTS) {
            String expected = Spike.EFFECTIVE_EXPECTED.get(ep.toString());
            for (int i = 0; i < Spike.ORDER.length; i++) {
                Subject s = Spike.ORDER[i];
                int status = mvc.perform(Spike.mockMvcRequest(ep).with(s.mockMvcUser()))
                        .andReturn().getResponse().getStatus();
                Oracle o = Oracle.of(status, ep.controller());
                Spike.obs("5", ep + " as " + s + " -> HTTP " + status + " (" + o + ")");
                assertThat(o).as("%s as %s (status %d)", ep, s, status)
                        .isEqualTo(expected.charAt(i) == 'G' ? Oracle.GRANTED : Oracle.DENIED);
                if (o == Oracle.DENIED) {
                    // 401 for anonymous (entry point), 403 for authenticated
                    assertThat(status).as("%s as %s", ep, s).isEqualTo(s == Subject.ANONYMOUS ? 401 : 403);
                }
            }
        }
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).as("controller bodies executed").isZero();
    }

    @Test
    void sentinelRunsAfterEverySecurityInterceptor_andOrdersAreRecorded() {
        ItemController proxy = ctx.getBean(ItemController.class);
        assertThat(proxy).isInstanceOf(Advised.class);
        List<String> chain = new ArrayList<>();
        List<Integer> orders = new ArrayList<>();
        for (Advisor a : ((Advised) proxy).getAdvisors()) {
            int order = a instanceof Ordered o ? o.getOrder() : Integer.MIN_VALUE;
            chain.add(order + " " + a.getClass().getSimpleName());
            orders.add(order);
            Spike.obs("5", "ItemController proxy advisor (outermost first): order=" + order + " "
                    + a.getClass().getName() + " advice=" + a.getAdvice().getClass().getSimpleName());
        }
        ctx.getBeansOfType(AuthorizationAdvisor.class).forEach((name, a) -> Spike.obs("5",
                "AuthorizationAdvisor bean " + name + " order=" + a.getOrder() + " " + a.getClass().getName()));
        for (AuthorizationInterceptorsOrder o : AuthorizationInterceptorsOrder.values()) {
            Spike.obs("5", "AuthorizationInterceptorsOrder." + o + " = " + o.getOrder());
        }
        Spike.obs("5", "EntryProbe order = " + Ordered.HIGHEST_PRECEDENCE + ", Sentinel order = "
                + Ordered.LOWEST_PRECEDENCE);
        // outermost first: probe, then security advisors, sentinel last
        assertThat(orders).isSorted();
        assertThat(orders.get(0)).isEqualTo(Ordered.HIGHEST_PRECEDENCE);
        assertThat(orders.get(orders.size() - 1)).isEqualTo(Ordered.LOWEST_PRECEDENCE);
        assertThat(chain.size()).isGreaterThan(2);
    }
}
