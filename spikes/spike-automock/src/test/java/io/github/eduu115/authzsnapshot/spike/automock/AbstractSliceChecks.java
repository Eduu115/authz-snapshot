package io.github.eduu115.authzsnapshot.spike.automock;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.automock.security.JwtAuthenticationFilter;
import io.github.eduu115.authzsnapshot.automock.web.ControllerBodyProbe;
import io.github.eduu115.authzsnapshot.automock.web.OrderController;
import io.github.eduu115.authzsnapshot.automock.web.ReportController;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.AuthzAnalyzer;
import java.lang.management.ManagementFactory;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.util.ReflectionTestUtils;

/** What every approach has to satisfy. Subclasses choose the approach with their annotations. */
abstract class AbstractSliceChecks {

    @Autowired
    protected ApplicationContext context;

    /** Every infrastructure address of the application points at a server that counts connection attempts. */
    @DynamicPropertySource
    static void infrastructureAddresses(DynamicPropertyRegistry registry) {
        String port = String.valueOf(ConnectionSentinel.shared().port());
        registry.add("spring.datasource.url", () -> "jdbc:postgresql://127.0.0.1:" + port + "/orders");
        registry.add("spring.kafka.bootstrap-servers", () -> "127.0.0.1:" + port);
        registry.add("spring.data.redis.host", () -> "127.0.0.1");
        registry.add("spring.data.redis.port", () -> port);
    }

    protected void observe(String key, Object value) {
        System.out.println("OBS|" + getClass().getSimpleName() + "|" + key + "|" + value);
    }

    @Test
    void startsFastAndNeverConnectsToInfrastructure() throws Exception {
        long sinceRefreshMs = System.currentTimeMillis() - context.getStartupDate();
        observe("ms-since-refresh-start", sinceRefreshMs);
        observe("jvm-uptime-ms", ManagementFactory.getRuntimeMXBean().getUptime());
        Thread.sleep(300);
        observe("connections-to-sentinel", ConnectionSentinel.shared().accepted());
        assertThat(ConnectionSentinel.shared().accepted()).isZero();
        assertThat(sinceRefreshMs).isLessThan(10_000);
    }

    @Test
    void producesTheHandWrittenSnapshot() throws Exception {
        AnalysisResult result = AuthzAnalyzer.analyze(context);
        observe("warnings", result.warnings());
        java.nio.file.Files.createDirectories(java.nio.file.Path.of("target"));
        java.nio.file.Files.writeString(java.nio.file.Path.of("target", "actual-" + getClass().getSimpleName() + ".md"), result.toMarkdown());
        assertThat(result.toMarkdown()).isEqualTo(ExpectedSnapshotFile.read());
        assertThat(result.methodSecurityEnabled()).isTrue();
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).isZero();
    }

    @Test
    void securityChainIsTheRealOneWithTheCustomFilter() {
        FilterChainProxy proxy = context.getBean(FilterChainProxy.class);
        boolean custom = proxy.getFilterChains().stream()
                .flatMap(chain -> chain.getFilters().stream())
                .anyMatch(filter -> filter.getClass() == JwtAuthenticationFilter.class);
        assertThat(custom).as("the real JwtAuthenticationFilter is in the chain").isTrue();
        Object filter = context.getBean(JwtAuthenticationFilter.class);
        assertThat(Mockito.mockingDetails(filter).isMock()).isFalse();
        // @Value("${app.jwt.secret}") has no value anywhere: it got a harmless default instead of failing.
        assertThat((String) ReflectionTestUtils.getField(filter, "secret")).isNotBlank();
    }

    @Test
    void everythingMissingIsMockedAndNothingExistingIs() {
        AutomockRegistry registry = context.getBean(AutomockRegistry.BEAN_NAME, AutomockRegistry.class);
        observe("mocked-types", registry.mockedTypes());
        assertThat(registry.mockedTypes())
                .contains("io.github.eduu115.authzsnapshot.automock.repo.AccountRepository")
                .doesNotContain(
                        "org.springframework.context.ApplicationContext",
                        "org.springframework.security.web.SecurityFilterChain",
                        "org.springframework.security.crypto.password.PasswordEncoder");
        for (String type : registry.mockedTypes()) {
            Map<String, ?> beans = context.getBeansOfType(classOf(type));
            assertThat(beans.values()).allMatch(bean -> Mockito.mockingDetails(bean).isMock());
        }
        // beans that exist for real are not replaced
        assertThat(Mockito.mockingDetails(context.getBean(org.springframework.security.crypto.password.PasswordEncoder.class)).isMock()).isFalse();
        assertThat(Mockito.mockingDetails(context.getBean(OrderController.class)).isMock()).isFalse();
    }

    @Test
    void objectProviderAndListOfBeansAreInjected() {
        Object controller = AopTestUtils.getUltimateTargetObject(context.getBean(ReportController.class));
        Object exporters = ReflectionTestUtils.getField(controller, "exporters");
        Object provider = ReflectionTestUtils.getField(controller, "audit");
        Object cache = ReflectionTestUtils.getField(controller, "cache");
        observe("exporters", exporters);
        observe("audit-provider-available", ((ObjectProvider<?>) provider).getIfAvailable() != null);
        assertThat(exporters).isInstanceOf(List.class);
        assertThat(provider).isInstanceOf(ObjectProvider.class);
        assertThat(cache).as("field injection of a type with no bean").isNotNull();
    }

    private static Class<?> classOf(String name) {
        try {
            return Class.forName(name);
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException(e);
        }
    }
}
