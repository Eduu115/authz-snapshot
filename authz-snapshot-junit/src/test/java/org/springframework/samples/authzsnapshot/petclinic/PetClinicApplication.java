package org.springframework.samples.authzsnapshot.petclinic;

import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * Laid out like spring-petclinic-rest: controllers in {@code web} that implement an API interface carrying the
 * mappings, and a plain {@code roles} component in {@code security} that the controllers read as
 * {@code @roles.OWNER_ADMIN}. It lives under {@code org.springframework.samples}, as petclinic does, so nothing in the
 * slice may tell application classes from Spring's by their package. Component scanning is declared the way
 * {@code @SpringBootApplication} declares it, so the slice's type filter applies.
 */
@SpringBootConfiguration
@ComponentScan(excludeFilters = @ComponentScan.Filter(type = FilterType.CUSTOM, classes = TypeExcludeFilter.class))
@EnableWebMvc
@EnableWebSecurity
// Spring Boot proxies classes, not interfaces (spring.aop.proxy-target-class=true); without Boot, say so here, or the
// controllers that implement OwnersApi become JDK proxies that MVC does not recognise as handlers.
@EnableMethodSecurity(proxyTargetClass = true)
public class PetClinicApplication {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(rules -> rules.anyRequest().authenticated()).csrf(csrf -> csrf.disable());
        return http.build();
    }
}
