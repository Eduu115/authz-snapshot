package io.github.eduu115.authzsnapshot.automock;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.eduu115.authzsnapshot.automock.config.JwtProperties;
import io.github.eduu115.authzsnapshot.automock.repo.AccountRepository;
import io.github.eduu115.authzsnapshot.automock.security.JwtAuthenticationFilter;
import io.github.eduu115.authzsnapshot.automock.security.OrderAccessChecker;
import io.github.eduu115.authzsnapshot.automock.service.OrderService;
import io.github.eduu115.authzsnapshot.automock.web.ControllerBodyProbe;
import io.github.eduu115.authzsnapshot.automock.web.OrderController;
import io.github.eduu115.authzsnapshot.automock.web.ReportController;
import io.github.eduu115.authzsnapshot.junit.slice.AuthzSnapshotTest;
import io.github.eduu115.authzsnapshot.junit.slice.AutomockRegistry;
import io.github.eduu115.authzsnapshot.servlet.AuthzAnalyzer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestContextManager;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * What {@code @AuthzSnapshotTest} promises, checked against an application that cannot start without infrastructure.
 * The snapshot itself is checked by {@link AccessControlTest}.
 */
@AuthzSnapshotTest
class SliceBehaviourTest {

    private static final Path EXPECTED = Path.of("..", "expected", "authz-snapshot.md");

    @Autowired
    ApplicationContext context;

    /** Every infrastructure address points at a server that counts connection attempts. */
    @DynamicPropertySource
    static void infrastructureAddresses(DynamicPropertyRegistry registry) {
        String port = String.valueOf(ConnectionSentinel.port());
        registry.add("spring.datasource.url", () -> "jdbc:postgresql://127.0.0.1:" + port + "/orders");
        registry.add("spring.kafka.bootstrap-servers", () -> "127.0.0.1:" + port);
        registry.add("spring.data.redis.host", () -> "127.0.0.1");
        registry.add("spring.data.redis.port", () -> port);
    }

    @Test
    void startsFastAndNeverConnectsToInfrastructure() throws Exception {
        Thread.sleep(300);
        assertThat(ConnectionSentinel.accepted()).isZero();
        assertThat(System.currentTimeMillis() - context.getStartupDate()).isLessThan(10_000);
    }

    @Test
    void theAnalysisIsByteForByteTheHandWrittenSnapshotAndRunsNoBusinessCode() throws Exception {
        String expected = Files.readString(EXPECTED, StandardCharsets.UTF_8);
        assertThat(AuthzAnalyzer.analyze(context).toMarkdown()).isEqualTo(expected);
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).isZero();
    }

    @Test
    void theSecurityChainIsTheRealOneAndItsCustomFilterIsNotAMock() {
        boolean inChain = context.getBean(FilterChainProxy.class).getFilterChains().stream()
                .flatMap(chain -> chain.getFilters().stream())
                .anyMatch(filter -> filter.getClass() == JwtAuthenticationFilter.class);
        assertThat(inChain).isTrue();
        // @Value("${app.jwt.secret}") is set nowhere: it got a default instead of failing the context.
        Object filter = context.getBean(JwtAuthenticationFilter.class);
        assertThat((String) ReflectionTestUtils.getField(filter, "secret")).isNotBlank();
    }

    @Test
    void missingDependenciesAreMockedAndTheMockedTypesAreReported() {
        AutomockRegistry registry = context.getBean(AutomockRegistry.BEAN_NAME, AutomockRegistry.class);
        assertThat(registry.mockedTypes()).contains(AccountRepository.class.getName(), OrderService.class.getName());
        assertThat(context.getBean(AccountRepository.class)).matches(bean -> Mockito.mockingDetails(bean).isMock());
        assertThat(context.getBean(OrderService.class)).matches(bean -> Mockito.mockingDetails(bean).isMock());
    }

    @Test
    void beansThatExistAreNeverReplacedByMocks() {
        assertThat(Mockito.mockingDetails(context.getBean(PasswordEncoder.class)).isMock()).isFalse();
        assertThat(Mockito.mockingDetails(context.getBean(OrderController.class)).isMock()).isFalse();
        assertThat(context.getBean(AutomockRegistry.class).mockedTypes())
                .doesNotContain(PasswordEncoder.class.getName(), JwtAuthenticationFilter.class.getName());
    }

    @Test
    void configurationPropertiesAreBoundForRealWithTheirDefaultsNotMocked() {
        JwtProperties properties = context.getBean(JwtProperties.class);
        assertThat(Mockito.mockingDetails(properties).isMock()).isFalse();
        assertThat(properties.getExpiry()).isEqualTo(Duration.ofHours(1));
        assertThat(properties.getIssuer()).isEqualTo("orders-service");
        assertThat(properties.getSecret()).as("no secret anywhere").isNull();
        AutomockRegistry registry = context.getBean(AutomockRegistry.class);
        assertThat(registry.boundTypes()).containsExactly(JwtProperties.class.getName());
        assertThat(registry.mockedTypes()).doesNotContain(JwtProperties.class.getName());
        Object filter = context.getBean(JwtAuthenticationFilter.class);
        assertThat(ReflectionTestUtils.getField(filter, "properties")).isSameAs(properties);
    }

    @Test
    void anObjectProviderAndAListOfBeansAreInjectedEmpty() {
        Object controller = AopTestUtils.getUltimateTargetObject(context.getBean(ReportController.class));
        assertThat(((ObjectProvider<?>) ReflectionTestUtils.getField(controller, "audit")).getIfAvailable()).isNull();
        assertThat((List<?>) ReflectionTestUtils.getField(controller, "exporters")).isEmpty();
        assertThat(ReflectionTestUtils.getField(controller, "cache")).as("a field").isNotNull();
    }

    // The variants below build their own contexts, because they change how the slice is built.

    @AuthzSnapshotTest(automock = false)
    static class WithoutAutomock {}

    @AuthzSnapshotTest(scan = AuthzSnapshotTest.Scan.ALL)
    static class WholeApplication {}

    @AuthzSnapshotTest(keep = OrderAccessChecker.class)
    static class KeepingTheSecurityBean {}

    private static ApplicationContext load(Class<?> testClass) throws Exception {
        return new TestContextManager(testClass).getTestContext().getApplicationContext();
    }

    private static Throwable rootCause(Throwable failure) {
        Throwable root = failure;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        return root;
    }

    @Test
    void withoutAutomockTheContextFailsWithSpringsOwnMessage() {
        assertThatThrownBy(() -> load(WithoutAutomock.class))
                .satisfies(failure -> assertThat(rootCause(failure).getMessage())
                        .contains("No qualifying bean of type")
                        .contains("io.github.eduu115.authzsnapshot.automock."));
    }

    @Test
    void scanningTheWholeApplicationStillFailsOnTheKafkaListenerThatNeedsAContainerFactoryByName() {
        assertThatThrownBy(() -> load(WholeApplication.class))
                .satisfies(failure ->
                        assertThat(rootCause(failure).getMessage()).contains("kafkaListenerContainerFactory"));
    }

    @Test
    void aMockedBeanThatSecurityUsesDoesNotChangeAnyVerdict() throws Exception {
        // @securityBean is a real component here, backed by a mocked repository; without it, the bean is absent.
        ApplicationContext withBean = load(KeepingTheSecurityBean.class);
        assertThat(withBean.getBean("securityBean")).isInstanceOf(OrderAccessChecker.class);
        assertThat(Mockito.mockingDetails(withBean.getBean("securityBean")).isMock()).isFalse();
        assertThat(context.containsBean("securityBean")).isFalse();
        String expected = Files.readString(EXPECTED, StandardCharsets.UTF_8);
        assertThat(AuthzAnalyzer.analyze(withBean).toMarkdown()).isEqualTo(expected);
    }
}
