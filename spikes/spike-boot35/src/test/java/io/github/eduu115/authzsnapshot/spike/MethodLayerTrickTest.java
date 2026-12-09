package io.github.eduu115.authzsnapshot.spike;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.spike.Spike.Ep;
import io.github.eduu115.authzsnapshot.spike.Spike.Oracle;
import io.github.eduu115.authzsnapshot.spike.Spike.Subject;
import io.github.eduu115.authzsnapshot.spike.web.ControllerBodyProbe;
import io.github.eduu115.authzsnapshot.spike.web.ItemController;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.Advised;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authorization.method.AuthorizationAdvisor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.util.SimpleMethodInvocation;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Technique 3: invoke the real method-security interceptors with a SimpleMethodInvocation whose proceed() throws
 * UnsupportedOperationException, so the controller is never reached.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(SentinelOracleConfig.class)
class MethodLayerTrickTest {

    enum R { GRANTED, DENIED, REVIEW }

    @Autowired
    ApplicationContext ctx;

    @Autowired
    MockMvc mvc;

    @Autowired
    ItemController proxy; // the CGLIB proxy bean

    @BeforeEach
    void reset() {
        ControllerBodyProbe.EXECUTIONS.set(0);
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    static Method method(String name) {
        for (Method m : ItemController.class.getMethods()) {
            if (m.getName().equals(name)) {
                return m;
            }
        }
        throw new IllegalArgumentException(name);
    }

    List<AuthorizationAdvisor> matching(Method m) {
        List<AuthorizationAdvisor> out = new ArrayList<>();
        for (AuthorizationAdvisor a : ctx.getBeansOfType(AuthorizationAdvisor.class).values()) {
            if (a.getPointcut().getClassFilter().matches(ItemController.class)
                    && a.getPointcut().getMethodMatcher().matches(m, ItemController.class)) {
                out.add(a);
            }
        }
        return out;
    }

    /** The trick. All matching advisors must grant. Returns REVIEW for anything unexpected. */
    R decide(Object bean, Method m, Object[] args, Authentication auth) {
        SecurityContextHolder.setContext(new SecurityContextImpl(auth));
        R result = R.GRANTED;
        for (AuthorizationAdvisor advisor : matching(m)) {
            try {
                advisor.invoke(new SimpleMethodInvocation(bean, m, args));
                result = R.REVIEW; // returned normally: impossible, proceed() always throws
            }
            catch (UnsupportedOperationException granted) {
                // reached proceed(): this advisor grants
            }
            catch (AccessDeniedException denied) { // AuthorizationDeniedException is a subclass
                return R.DENIED;
            }
            catch (Throwable other) {
                Spike.obs("3", "REVIEW: " + other);
                return R.REVIEW;
            }
        }
        return result;
    }

    static Object[] nullArgs(Method m) {
        return new Object[m.getParameterCount()];
    }

    @Test
    void whichAdvisorsMatchEachHandlerMethod() {
        for (String name : List.of("get", "update", "delete", "create")) {
            List<String> names = new ArrayList<>();
            matching(method(name)).forEach(a -> names.add(a.getClass().getSimpleName() + "(order=" + a.getOrder() + ")"));
            Spike.obs("3", "ItemController#" + name + " matching advisors: " + names);
        }
        assertThat(matching(method("get"))).isEmpty();
        assertThat(matching(method("update"))).hasSize(1);
        assertThat(matching(method("delete"))).hasSize(1);
        assertThat(matching(method("create"))).hasSize(1);
        // Same advisor object serves all three: the @PreAuthorize one (order 200)
        assertThat(matching(method("update")).get(0).getOrder()).isEqualTo(200);
    }

    @Test
    void roleOnlyEndpointsMatchTheHandWrittenTableAndTheMockMvcGroundTruth() throws Exception {
        for (Ep ep : Spike.ENDPOINTS) {
            if (!(ep.method().equals("PUT") || ep.method().equals("POST"))) {
                continue;
            }
            Method m = method(ep.method().equals("PUT") ? "update" : "create");
            String expected = Spike.METHOD_EXPECTED.get(ep.toString());
            for (int i = 0; i < Spike.ORDER.length; i++) {
                Subject s = Spike.ORDER[i];
                R trick = decide(proxy, m, nullArgs(m), s.synthetic());
                assertThat(trick).as("%s as %s vs hand-written", ep, s)
                        .isEqualTo(expected.charAt(i) == 'G' ? R.GRANTED : R.DENIED);

                SentinelOracleConfig.REACHED_PROXY.set(false);
                int status = mvc.perform(Spike.mockMvcRequest(ep).with(s.mockMvcUser()))
                        .andReturn().getResponse().getStatus();
                boolean reached = SentinelOracleConfig.REACHED_PROXY.get();
                Oracle truth = Oracle.of(status, true);
                Spike.obs("3", ep + " as " + s + ": trick=" + trick + " mockmvc=" + status + " reachedMethodLayer=" + reached);
                if (reached) {
                    // HTTP layer let it through, so MockMvc's 299 vs 403 is the method layer's answer alone
                    assertThat(trick == R.GRANTED).as("%s as %s vs MockMvc", ep, s)
                            .isEqualTo(truth == Oracle.GRANTED);
                }
                else {
                    // blocked by the HTTP layer (anonymous): MockMvc cannot observe the method layer
                    assertThat(truth).isEqualTo(Oracle.DENIED);
                }
            }
        }
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).isZero();
    }

    @Test
    void roleHierarchyIsAppliedByTheRealInterceptor() {
        Method create = method("create"); // hasRole('TEACHER')
        assertThat(decide(proxy, create, nullArgs(create), Subject.ADMIN.synthetic())).isEqualTo(R.GRANTED);
        assertThat(decide(proxy, create, nullArgs(create), Subject.TEACHER.synthetic())).isEqualTo(R.GRANTED);
        assertThat(decide(proxy, create, nullArgs(create), Subject.STUDENT.synthetic())).isEqualTo(R.DENIED);
    }

    @Test
    void argumentDependentSpelIsNotReliableWithNullArguments() throws Exception {
        Method delete = method("delete"); // hasRole('ADMIN') or #id == 42
        for (Subject s : Spike.ORDER) {
            R nulls = decide(proxy, delete, new Object[] {null}, s.synthetic());
            R one = decide(proxy, delete, new Object[] {1L}, s.synthetic());
            R fortyTwo = decide(proxy, delete, new Object[] {42L}, s.synthetic());
            Spike.obs("3", "DELETE as " + s + ": args=[null] -> " + nulls + ", args=[1] -> " + one
                    + ", args=[42] -> " + fortyTwo);
        }
        // Null arguments behave like "id != 42": silently DENIED for non-admins. The real answer is
        // argument-dependent (42 is granted to every authenticated user), so the trick says D where the truth is ?.
        assertThat(decide(proxy, delete, new Object[] {null}, Subject.STUDENT.synthetic())).isEqualTo(R.DENIED);
        // ...and MockMvc proves the student CAN call DELETE /api/items/42:
        int status = mvc.perform(Spike.mockMvcRequest(new Ep("DELETE", "/api/items/42", "default", true, true))
                .with(Subject.STUDENT.mockMvcUser())).andReturn().getResponse().getStatus();
        assertThat(status).isEqualTo(SentinelOracleConfig.SENTINEL_STATUS);
        // With the right concrete argument the interceptor is exact, which is what makes a 3-valued evaluator
        // (or a probing strategy over concrete values) necessary:
        assertThat(decide(proxy, delete, new Object[] {42L}, Subject.STUDENT.synthetic())).isEqualTo(R.GRANTED);
        assertThat(decide(proxy, delete, new Object[] {1L}, Subject.STUDENT.synthetic())).isEqualTo(R.DENIED);
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).isZero();
    }

    @Test
    void proxyVersusRawTargetAsTheInvocationTarget() {
        Method create = method("create");
        Object proxyBean = proxy;
        Object rawTarget = AopTestUtils.getUltimateTargetObject(proxyBean);
        Spike.obs("3", "proxy class=" + proxyBean.getClass().getName() + " isAdvised=" + (proxyBean instanceof Advised)
                + " raw class=" + rawTarget.getClass().getName());
        Object freshInstance = new ItemController(); // never proxied, never injected
        for (Subject s : Spike.ORDER) {
            R viaProxy = decide(proxyBean, create, nullArgs(create), s.synthetic());
            R viaRaw = decide(rawTarget, create, nullArgs(create), s.synthetic());
            R viaFresh = decide(freshInstance, create, nullArgs(create), s.synthetic());
            Spike.obs("3", "create as " + s + ": proxy=" + viaProxy + " raw=" + viaRaw + " fresh=" + viaFresh);
            assertThat(viaRaw).isEqualTo(viaProxy);
            assertThat(viaFresh).isEqualTo(viaProxy);
        }
        // What if the target is null or of another class? Recorded, not asserted.
        for (Object weird : new Object[] {null, "a string"}) {
            R r = decide(weird, create, nullArgs(create), Subject.TEACHER.synthetic());
            Spike.obs("3", "create as TEACHER with target=" + weird + " -> " + r);
        }
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).isZero();
    }
}
