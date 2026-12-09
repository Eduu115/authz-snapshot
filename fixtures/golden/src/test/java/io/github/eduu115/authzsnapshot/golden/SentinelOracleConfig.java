package io.github.eduu115.authzsnapshot.golden;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Test-only oracle. Two aspects around every {@code @RestController} method:
 * <ul>
 *   <li>{@link EntryProbe} runs BEFORE every security interceptor and records that the request got past the
 *       HTTP layer and reached the controller proxy.</li>
 *   <li>{@link SentinelAspect} runs AFTER every security interceptor (lowest precedence) and short-circuits the
 *       call, so the controller body never executes. The sentinel is mapped to HTTP 299.</li>
 * </ul>
 */
@TestConfiguration(proxyBeanMethods = false)
public class SentinelOracleConfig {

    public static final int SENTINEL_STATUS = 299;

    public static final ThreadLocal<Boolean> REACHED_PROXY = ThreadLocal.withInitial(() -> false);

    @Bean
    EntryProbe entryProbe() {
        return new EntryProbe();
    }

    @Bean
    SentinelAspect sentinelAspect() {
        return new SentinelAspect();
    }

    @Bean
    SentinelAdvice sentinelAdvice() {
        return new SentinelAdvice();
    }

    public static class SentinelReached extends RuntimeException {
        public SentinelReached() {
            super("sentinel: access granted, controller skipped", null, false, false);
        }
    }

    @Aspect
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public static class EntryProbe {
        @Around("@within(org.springframework.web.bind.annotation.RestController)")
        public Object around(ProceedingJoinPoint pjp) throws Throwable {
            REACHED_PROXY.set(true);
            return pjp.proceed();
        }
    }

    @Aspect
    @Order(Ordered.LOWEST_PRECEDENCE)
    public static class SentinelAspect {
        @Around("@within(org.springframework.web.bind.annotation.RestController)")
        public Object around(ProceedingJoinPoint pjp) {
            throw new SentinelReached();
        }
    }

    @RestControllerAdvice
    public static class SentinelAdvice {
        @ExceptionHandler(SentinelReached.class)
        public ResponseEntity<String> handle(SentinelReached e) {
            return ResponseEntity.status(SENTINEL_STATUS).body("sentinel");
        }
    }
}
