package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.golden.ExpectedSnapshot.Row;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping;

/** Lists the real handler mappings and security chains to target/golden-discovery.txt (input for M3). */
@SpringBootTest
class GoldenDiscoveryTest {

    @Autowired
    ApplicationContext ctx;

    @Autowired
    FilterChainProxy filterChainProxy;

    @Test
    void everyExpectedRowExistsAmongTheRealMappings() throws Exception {
        StringBuilder out = new StringBuilder();
        List<String> mappingKeys = new ArrayList<>();

        out.append("== RequestMappingInfoHandlerMapping beans ==\n");
        Map<String, RequestMappingInfoHandlerMapping> maps = ctx.getBeansOfType(RequestMappingInfoHandlerMapping.class);
        for (var e : maps.entrySet()) {
            out.append("-- bean ").append(e.getKey()).append(" (").append(e.getValue().getClass().getName())
                    .append(")\n");
            for (var m : e.getValue().getHandlerMethods().entrySet()) {
                RequestMappingInfo info = m.getKey();
                HandlerMethod hm = m.getValue();
                Set<String> methods = info.getMethodsCondition().getMethods().stream().map(Enum::name)
                        .collect(Collectors.toCollection(java.util.TreeSet::new));
                Set<String> patterns = info.getPatternValues();
                out.append(String.format("  %s %s -> %s#%s | bean=%s | %s%n", methods, patterns,
                        hm.getBeanType().getSimpleName(), hm.getMethod().getName(), hm.getBean(), info));
                for (String p : patterns) {
                    if (methods.isEmpty()) {
                        mappingKeys.add("* " + p);
                    }
                    for (String me : methods) {
                        mappingKeys.add(me + " " + p);
                    }
                }
            }
        }

        out.append("\n== Security filter chains (FilterChainProxy order) ==\n");
        int n = 1;
        for (SecurityFilterChain chain : filterChainProxy.getFilterChains()) {
            out.append("c").append(n++).append(" ").append(chain.getClass().getSimpleName());
            if (chain instanceof DefaultSecurityFilterChain d) {
                out.append(" matcher=").append(d.getRequestMatcher());
            }
            out.append("\n");
            for (Filter f : chain.getFilters()) {
                out.append("    ").append(f.getClass().getName()).append("\n");
            }
        }

        Path target = Path.of("target", "golden-discovery.txt");
        Files.createDirectories(target.getParent());
        Files.writeString(target, out.toString());

        ExpectedSnapshot snapshot = ExpectedSnapshot.parse(ExpectedSnapshot.defaultFile());
        List<String> missing = new ArrayList<>();
        for (Row row : snapshot.rows) {
            if (!mappingKeys.contains(row.label()) && !mappingKeys.contains("* " + row.path())) {
                missing.add(row.label() + " (" + row.handler() + ")");
            }
        }
        assertThat(missing).as("expected rows with no real handler mapping; see target/golden-discovery.txt")
                .isEmpty();
    }
}
