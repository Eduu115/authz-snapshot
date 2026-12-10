package io.github.eduu115.authzsnapshot.spike.automock;

import io.github.eduu115.authzsnapshot.automock.config.SecurityConfig;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;

/**
 * Approach (b): the framework's own web slice (all controllers) plus the mock fallback, with the security configuration
 * imported as users do today. Spring Boot moved {@code @WebMvcTest} between 3.5 and 4, hence this per-line copy.
 */
@WebMvcTest
@Import(SecurityConfig.class)
@AutomockSlice(mode = AutomockSlice.Mode.RESOLVER_ONLY)
class WebMvcTestApproachTest extends AbstractSliceChecks {}
