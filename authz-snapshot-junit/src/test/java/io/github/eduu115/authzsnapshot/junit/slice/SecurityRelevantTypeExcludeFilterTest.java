package io.github.eduu115.authzsnapshot.junit.slice;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Controller;
import org.springframework.stereotype.Repository;
import org.springframework.stereotype.Service;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.filter.OncePerRequestFilter;

class SecurityRelevantTypeExcludeFilterTest {

    @Controller
    static class WebController {}

    @RestControllerAdvice
    static class Advice {}

    @Component
    static class TokenFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) {}
    }

    @Component
    static class Evaluator implements PermissionEvaluator {
        @Override
        public boolean hasPermission(Authentication authentication, Object target, Object permission) {
            return false;
        }

        @Override
        public boolean hasPermission(
                Authentication authentication, java.io.Serializable id, String type, Object permission) {
            return false;
        }
    }

    @Configuration
    @EnableMethodSecurity
    static class Enabling {}

    @Configuration
    static class DeclaringSecurityBeans {
        @Bean
        RoleHierarchy hierarchy() {
            return RoleHierarchyImpl.withDefaultRolePrefix().build();
        }

        @Bean
        SecurityFilterChain chain() {
            return null;
        }
    }

    @Configuration
    static class DeclaringOnlyInfrastructure {
        @Bean
        String topic() {
            return "orders";
        }
    }

    @Service
    static class BusinessService {}

    @Repository
    static class DataAccess {}

    @Component
    static class Checker {}

    @Component
    static class Listener {}

    private static Set<String> scan(Set<String> keep) {
        ClassPathScanningCandidateComponentProvider provider = new ClassPathScanningCandidateComponentProvider(true);
        provider.addExcludeFilter(new SecurityRelevantTypeExcludeFilter(keep));
        return provider.findCandidateComponents(SecurityRelevantTypeExcludeFilterTest.class.getPackageName()).stream()
                .map(BeanDefinition::getBeanClassName)
                .filter(name -> name.startsWith(SecurityRelevantTypeExcludeFilterTest.class.getName() + "$"))
                .map(name -> name.substring(name.indexOf('$') + 1))
                .collect(Collectors.toSet());
    }

    @Test
    void keepsWebAndSecurityAndDropsTheRest() {
        assertThat(scan(Set.of()))
                .containsExactlyInAnyOrder(
                        "WebController", "Advice", "TokenFilter", "Evaluator", "Enabling", "DeclaringSecurityBeans");
    }

    @Test
    void keepsWhatTheTestAsksFor() {
        assertThat(scan(Set.of(Checker.class.getName())))
                .contains("Checker")
                .doesNotContain("Listener", "BusinessService");
    }

    @Test
    void equalFiltersShareASpringContext() {
        assertThat(new SecurityRelevantTypeExcludeFilter(Set.of("a")))
                .isEqualTo(new SecurityRelevantTypeExcludeFilter(Set.of("a")));
        assertThat(new SecurityRelevantTypeExcludeFilter(Set.of("a")))
                .isNotEqualTo(new SecurityRelevantTypeExcludeFilter(Set.of()));
    }
}
