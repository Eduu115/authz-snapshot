package es.gubia.authzsnapshot.junit.slice.beanrefs;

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
 * Laid out like spring-petclinic-rest: controllers in {@code web}, a plain {@code roles} component in {@code security}
 * that the controllers read as {@code @roles.OWNER_ADMIN}. Component scanning is declared the way
 * {@code @SpringBootApplication} declares it, so the slice's type filter applies.
 */
@SpringBootConfiguration
@ComponentScan(excludeFilters = @ComponentScan.Filter(type = FilterType.CUSTOM, classes = TypeExcludeFilter.class))
@EnableWebMvc
@EnableWebSecurity
@EnableMethodSecurity
public class PetClinicApplication {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(rules -> rules.anyRequest().authenticated()).csrf(csrf -> csrf.disable());
        return http.build();
    }
}
