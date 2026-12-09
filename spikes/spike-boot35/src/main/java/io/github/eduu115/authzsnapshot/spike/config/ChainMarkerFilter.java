package io.github.eduu115.authzsnapshot.spike.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/** Spike-only filter that tags the response with the name of the security chain that handled it. */
public class ChainMarkerFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Chain";

    private final String name;

    public ChainMarkerFilter(String name) {
        this.name = name;
    }

    public String getName() {
        return this.name;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        response.setHeader(HEADER, this.name);
        chain.doFilter(request, response);
    }
}
