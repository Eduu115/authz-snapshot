package io.github.eduu115.authzsnapshot.automock.security;

import io.github.eduu115.authzsnapshot.automock.service.JwtService;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwt;

    @Value("${app.jwt.secret}")
    private String secret;

    public JwtAuthenticationFilter(JwtService jwt) {
        this.jwt = jwt;
    }

    @PostConstruct
    void checkConfiguration() {
        if (secret == null) {
            throw new IllegalStateException("app.jwt.secret is required");
        }
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            String username = jwt.usernameOf(header.substring(7));
            SecurityContextHolder.getContext()
                    .setAuthentication(new UsernamePasswordAuthenticationToken(username, null, List.of()));
        }
        chain.doFilter(request, response);
    }
}
