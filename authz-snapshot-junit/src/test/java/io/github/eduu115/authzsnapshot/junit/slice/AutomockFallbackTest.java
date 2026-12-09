package io.github.eduu115.authzsnapshot.junit.slice;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.support.PropertySourcesPlaceholderConfigurer;
import org.springframework.core.env.StandardEnvironment;

/** The mock fallback on plain Spring, with every injection style a service mixes. */
class AutomockFallbackTest {

    interface UserRepository {
        long count();
    }

    interface Mailer {}

    interface Plugin {}

    interface Notifier {}

    interface Audit {}

    /** A final class: Mockito's inline mock maker can still replace it. */
    static final class LegacyClient {}

    static class RealPlugin implements Plugin {}

    @Configuration
    static class Application {

        @Bean
        Real real() {
            return new Real();
        }

        @Bean
        Consumer consumer(
                UserRepository users,
                ApplicationContext context,
                Optional<Audit> audit,
                ObjectProvider<Audit> provider) {
            return new Consumer(users, context, audit, provider);
        }

        @Bean
        FieldInjected fieldInjected() {
            return new FieldInjected();
        }

        @Bean
        Values values(
                @Value("${missing.text}") String text,
                @Value("${missing.number}") int number,
                @Value("${missing.flag}") boolean flag,
                @Value("${missing.timeout}") Duration timeout,
                @Value("${present.text}") String present,
                @Value("${missing.with.default:fallback}") String withDefault) {
            return new Values(text, number, flag, timeout, present, withDefault);
        }

        @Bean
        Groups groups(List<Plugin> plugins, Set<Notifier> notifiers, Map<String, Audit> audits, Plugin[] array) {
            return new Groups(plugins, notifiers, audits, array);
        }
    }

    static class Real {}

    record Consumer(
            UserRepository users, ApplicationContext context, Optional<Audit> audit, ObjectProvider<Audit> provider) {}

    static class FieldInjected {
        @Autowired
        Mailer mailer;

        @Autowired
        LegacyClient legacy;

        @Autowired
        Real real;
    }

    record Values(String text, int number, boolean flag, Duration timeout, String present, String withDefault) {}

    record Groups(List<Plugin> plugins, Set<Notifier> notifiers, Map<String, Audit> audits, Plugin[] array) {}

    /** The application context of a real application has a strict placeholder configurer; a bare one does not. */
    @Configuration
    static class StrictPlaceholders {
        @Bean
        static PropertySourcesPlaceholderConfigurer placeholders() {
            return new PropertySourcesPlaceholderConfigurer();
        }
    }

    private static AnnotationConfigApplicationContext start(Set<String> noMock, Class<?>... classes) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.setEnvironment(new StandardEnvironment());
        context.getEnvironment().getSystemProperties().put("present.text", "from the environment");
        AutomockRegistry registry = new AutomockRegistry();
        context.getBeanFactory().registerSingleton(AutomockRegistry.BEAN_NAME, registry);
        context.getDefaultListableBeanFactory()
                .setAutowireCandidateResolver(new AutomockAutowireCandidateResolver(registry, noMock));
        context.register(StrictPlaceholders.class);
        context.register(classes);
        context.refresh();
        return context;
    }

    @Test
    void missingConstructorFieldAndBeanMethodDependenciesAreMocked() {
        try (AnnotationConfigApplicationContext context = start(Set.of(), Application.class)) {
            Consumer consumer = context.getBean(Consumer.class);
            FieldInjected fields = context.getBean(FieldInjected.class);

            assertThat(Mockito.mockingDetails(consumer.users()).isMock()).isTrue();
            assertThat(Mockito.mockingDetails(fields.mailer).isMock()).isTrue();
            assertThat(Mockito.mockingDetails(fields.legacy).isMock())
                    .as("a final class")
                    .isTrue();
            assertThat(consumer.users()).isSameAs(context.getBean(UserRepository.class));
            assertThat(context.getBean(AutomockRegistry.class).mockedTypes())
                    .containsExactlyInAnyOrder(
                            UserRepository.class.getName(), Mailer.class.getName(), LegacyClient.class.getName());
        }
    }

    @Test
    void beansThatExistAreNeverReplacedAndContainerTypesAreNotMocked() {
        try (AnnotationConfigApplicationContext context = start(Set.of(), Application.class)) {
            assertThat(Mockito.mockingDetails(context.getBean(Real.class)).isMock())
                    .isFalse();
            assertThat(context.getBean(FieldInjected.class).real).isSameAs(context.getBean(Real.class));
            assertThat(context.getBean(Consumer.class).context()).isSameAs(context);
            assertThat(context.getBean(AutomockRegistry.class).mockedTypes())
                    .noneMatch(name -> name.contains("ApplicationContext") || name.contains("Real"));
        }
    }

    @Test
    void optionalAndObjectProviderStayAbsent() {
        try (AnnotationConfigApplicationContext context = start(Set.of(), Application.class)) {
            Consumer consumer = context.getBean(Consumer.class);
            assertThat(consumer.audit()).isEmpty();
            assertThat(consumer.provider().getIfAvailable()).isNull();
            assertThat(context.getBean(AutomockRegistry.class).mockedTypes()).doesNotContain(Audit.class.getName());
        }
    }

    @Test
    void unsetValuePlaceholdersGetADefaultOfTheirType() {
        try (AnnotationConfigApplicationContext context = start(Set.of(), Application.class)) {
            Values values = context.getBean(Values.class);
            assertThat(values.text()).isNotBlank();
            assertThat(values.number()).isZero();
            assertThat(values.flag()).isFalse();
            assertThat(values.timeout()).isEqualTo(Duration.ZERO);
            assertThat(values.present()).as("a value that is set is used").isEqualTo("from the environment");
            assertThat(values.withDefault()).as("an explicit default is used").isEqualTo("fallback");
        }
    }

    @Test
    void missingGroupsOfBeansAreEmpty() {
        try (AnnotationConfigApplicationContext context = start(Set.of(), Application.class)) {
            Groups groups = context.getBean(Groups.class);
            assertThat(groups.plugins()).isEmpty();
            assertThat(groups.notifiers()).isEmpty();
            assertThat(groups.audits()).isEmpty();
            assertThat(groups.array()).isEmpty();
        }
    }

    @Test
    void groupsOfExistingBeansAreLeftAlone() {
        @Configuration
        class WithPlugin extends Application {
            @Bean
            Plugin plugin() {
                return new RealPlugin();
            }
        }
        try (AnnotationConfigApplicationContext context = start(Set.of(), WithPlugin.class)) {
            assertThat(context.getBean(Groups.class).plugins()).singleElement().isInstanceOf(RealPlugin.class);
        }
    }

    @Test
    void aTypeInNoMockFailsWithSpringsOwnMessage() {
        assertThatThrownBy(() -> start(Set.of(UserRepository.class.getName()), Application.class))
                .hasRootCauseInstanceOf(NoSuchBeanDefinitionException.class)
                .hasMessageContaining(UserRepository.class.getName());
    }

    @Test
    void aQualifiedMissingDependencyIsMockedOnce() {
        @Configuration
        class Qualified {
            @Bean
            String one(@Qualifier("mailer") Mailer mailer) {
                return "one";
            }

            @Bean
            Integer two(Mailer mailer) {
                return 2;
            }
        }
        try (AnnotationConfigApplicationContext context = start(Set.of(), Qualified.class)) {
            assertThat(context.getBeansOfType(Mailer.class)).hasSize(1);
        }
    }

    @Test
    void withoutAStrictPlaceholderConfigurerTheLeftoverPlaceholderIsStillReplaced() {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        AutomockRegistry registry = new AutomockRegistry();
        context.getDefaultListableBeanFactory()
                .setAutowireCandidateResolver(new AutomockAutowireCandidateResolver(registry, Set.of()));
        context.register(Application.class);
        context.refresh();
        try (context) {
            assertThat(context.getBean(Values.class).number()).isZero();
        }
    }

    @ConfigurationProperties("app.jwt")
    static class JwtProperties {
        private Duration expiry = Duration.ofHours(1);
        private String secret;
        private String issuer = "orders";

        public Duration getExpiry() {
            return expiry;
        }

        public void setExpiry(Duration expiry) {
            this.expiry = expiry;
        }

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        public String getIssuer() {
            return issuer;
        }

        public void setIssuer(String issuer) {
            this.issuer = issuer;
        }
    }

    @ConfigurationProperties("app.broken")
    static class BrokenProperties {
        BrokenProperties() {
            throw new IllegalStateException("cannot be created");
        }

        public String name() {
            return "x";
        }
    }

    @Configuration
    static class UsesProperties {
        @Bean
        String token(JwtProperties properties) {
            return properties.getIssuer();
        }

        @Bean
        Integer other(BrokenProperties properties) {
            return 1;
        }
    }

    @Test
    void configurationPropertiesAreBoundForRealWithTheirDefaultsAndTheEnvironment() {
        System.setProperty("app.jwt.issuer", "from-env");
        try (AnnotationConfigApplicationContext context = start(Set.of(), UsesProperties.class)) {
            JwtProperties properties = context.getBean(JwtProperties.class);
            assertThat(Mockito.mockingDetails(properties).isMock()).isFalse();
            assertThat(properties.getExpiry())
                    .as("the default the class declares")
                    .isEqualTo(Duration.ofHours(1));
            assertThat(properties.getSecret()).isNull();
            assertThat(properties.getIssuer())
                    .as("a value the environment sets")
                    .isEqualTo("from-env");
            assertThat(context.getBean(AutomockRegistry.class).boundTypes())
                    .containsExactly(JwtProperties.class.getName());
            assertThat(context.getBean(AutomockRegistry.class).mockedTypes())
                    .doesNotContain(JwtProperties.class.getName());
        } finally {
            System.clearProperty("app.jwt.issuer");
        }
    }

    @Test
    void aPropertiesTypeThatCannotBeBoundFallsBackToAMock() {
        try (AnnotationConfigApplicationContext context = start(Set.of(), UsesProperties.class)) {
            assertThat(Mockito.mockingDetails(context.getBean(BrokenProperties.class))
                            .isMock())
                    .isTrue();
            assertThat(context.getBean(AutomockRegistry.class).mockedTypes())
                    .contains(BrokenProperties.class.getName());
        }
    }
}
