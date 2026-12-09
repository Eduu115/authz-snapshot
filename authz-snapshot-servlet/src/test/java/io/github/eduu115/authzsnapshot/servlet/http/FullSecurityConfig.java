package io.github.eduu115.authzsnapshot.servlet.http;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.IpAddressAuthorizationManager;
import org.springframework.security.web.access.expression.DefaultHttpSecurityExpressionHandler;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * Plain Spring (no Boot) security configuration with every rule kind the analyzer knows, written by hand for the
 * expectations in {@link HttpLayerAnalyzerTest}.
 *
 * <pre>
 * c1  web.ignoring()  /ignored/**
 * c2  @Order(1)  securityMatcher /admin/**   1 anyRequest hasRole(ADMIN)           filters: TraceFilter, AuditFilter
 * c3  @Order(2)  default                                                            filters: AuditFilter
 *      1 /public/**  permitAll          9  /expr/**   expr(... request.method ...)
 *      2 /locked/**  denyAll           10  /expr2/**  expr(hasRole('STUDENT')) with its own role hierarchy
 *      3 /me/**      authenticated     11  /ip/**     hasIpAddress
 *      4 /fully/**   fullyAuthenticated 12 /custom/**  lambda manager
 *      5 /anon/**    anonymous         13  /boom/**   manager that throws
 *      6 /rm/**      rememberMe        14  POST /post/**  hasRole(ADMIN)
 *      7 /staff/**   hasAnyRole(TEACHER, ADMIN)  15 /team/** hasRole(TEACHER)
 *      8 /scope/**   hasAuthority(SCOPE_x)        16 anyRequest authenticated
 * </pre>
 *
 * The role hierarchy is ADMIN &gt; TEACHER &gt; STUDENT.
 */
@Configuration
@EnableWebSecurity
@EnableWebMvc
class FullSecurityConfig {

    @Bean
    static RoleHierarchy roleHierarchy() {
        return hierarchy();
    }

    static RoleHierarchy hierarchy() {
        return RoleHierarchyImpl.withDefaultRolePrefix()
                .role("ADMIN")
                .implies("TEACHER")
                .role("TEACHER")
                .implies("STUDENT")
                .build();
    }

    @Bean
    WebSecurityCustomizer ignoring() {
        return web -> web.ignoring().requestMatchers("/ignored/**");
    }

    @Bean
    @Order(1)
    SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
        http.securityMatcher("/admin/**")
                .authorizeHttpRequests(a -> a.anyRequest().hasRole("ADMIN"))
                .csrf(c -> c.disable())
                .addFilterBefore(new TraceFilter(), AuthorizationFilter.class)
                .addFilterBefore(new AuditFilter(), AuthorizationFilter.class);
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain mainChain(HttpSecurity http) throws Exception {
        WebExpressionAuthorizationManager studentExpr = new WebExpressionAuthorizationManager("hasRole('STUDENT')");
        DefaultHttpSecurityExpressionHandler handler = new DefaultHttpSecurityExpressionHandler();
        handler.setRoleHierarchy(hierarchy());
        studentExpr.setExpressionHandler(handler);

        http.authorizeHttpRequests(a -> a.requestMatchers("/public/**")
                        .permitAll()
                        .requestMatchers("/locked/**")
                        .denyAll()
                        .requestMatchers("/me/**")
                        .authenticated()
                        .requestMatchers("/fully/**")
                        .fullyAuthenticated()
                        .requestMatchers("/anon/**")
                        .access(AuthenticatedAuthorizationManager.anonymous())
                        .requestMatchers("/rm/**")
                        .access(AuthenticatedAuthorizationManager.rememberMe())
                        .requestMatchers("/staff/**")
                        .hasAnyRole("TEACHER", "ADMIN")
                        .requestMatchers("/scope/**")
                        .hasAuthority("SCOPE_x")
                        .requestMatchers("/expr/**")
                        .access(new WebExpressionAuthorizationManager("hasRole('ADMIN') or request.method == 'GET'"))
                        .requestMatchers("/expr2/**")
                        .access(studentExpr)
                        .requestMatchers("/ip/**")
                        .access(IpAddressAuthorizationManager.hasIpAddress("10.0.0.0/8"))
                        .requestMatchers("/custom/**")
                        .access((authentication, context) -> new AuthorizationDecision(true))
                        .requestMatchers("/boom/**")
                        .access((authentication, context) -> {
                            throw new IllegalStateException("boom");
                        })
                        .requestMatchers(HttpMethod.POST, "/post/**")
                        .hasRole("ADMIN")
                        .requestMatchers("/team/**")
                        .hasRole("TEACHER")
                        .anyRequest()
                        .authenticated())
                .csrf(c -> c.disable())
                .addFilterBefore(new AuditFilter(), AuthorizationFilter.class);
        return http.build();
    }

    static class TraceFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            chain.doFilter(request, response);
        }
    }

    static class AuditFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            chain.doFilter(request, response);
        }
    }
}
