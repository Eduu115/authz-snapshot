package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;

import io.github.eduu115.authzsnapshot.golden.ExpectedSnapshot.Row;
import io.github.eduu115.authzsnapshot.golden.web.ControllerBodyProbe;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Checks every certain cell (check or cross) of expected/authz-snapshot.md against the real app, through MockMvc
 * and the sentinel advice (299 = allowed, 401/403 = denied). Cells with a question mark are skipped and counted.
 */
@SpringBootTest
@Import(SentinelOracleConfig.class)
class GoldenOracleTest {

    @Autowired
    WebApplicationContext ctx;

    MockMvc mvc;
    ExpectedSnapshot snapshot;

    @BeforeEach
    void setUp() throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(ctx).apply(springSecurity()).build();
        snapshot = ExpectedSnapshot.parse(ExpectedSnapshot.defaultFile());
        ControllerBodyProbe.EXECUTIONS.set(0);
    }

    /** One visible test per certain cell. */
    @TestFactory
    Stream<DynamicTest> everyCertainCell() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Row row : snapshot.rows) {
            for (String subject : snapshot.subjects) {
                String expected = row.cells().get(subject);
                if (!isCertain(expected)) {
                    continue;
                }
                tests.add(DynamicTest.dynamicTest(row.label() + " as " + subject + " expects " + expected, () -> {
                    String actual = observe(row, subject);
                    assertThat(actual).as("%s as %s (handler %s)", row.label(), subject, row.handler())
                            .isEqualTo(expected);
                    assertThat(ControllerBodyProbe.EXECUTIONS.get()).as("controller bodies executed").isZero();
                }));
            }
        }
        return tests.stream();
    }

    /** All mismatches in one message. */
    @Test
    void allCertainCellsMatch() {
        int checked = 0;
        int skipped = 0;
        List<String> mismatches = new ArrayList<>();
        for (Row row : snapshot.rows) {
            for (String subject : snapshot.subjects) {
                String expected = row.cells().get(subject);
                if (!isCertain(expected)) {
                    skipped++;
                    continue;
                }
                checked++;
                String actual = observe(row, subject);
                if (!actual.equals(expected)) {
                    mismatches.add("row [" + row.label() + "] subject [" + subject + "] expected [" + expected
                            + "] actual [" + actual + "]");
                }
            }
        }
        System.out.println("GOLDEN-ORACLE rows=" + snapshot.rows.size() + " checked=" + checked + " skipped(?)="
                + skipped + " mismatches=" + mismatches.size());
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).as("controller bodies executed").isZero();
        assertThat(mismatches).as("oracle disagrees with expected cells (checked=%d, skipped=%d)", checked, skipped)
                .isEmpty();
    }

    private static boolean isCertain(String cell) {
        return cell.equals("✓") || cell.equals("✗");
    }

    /** Performs the request and maps the status to a cell. Unexpected statuses fail with details. */
    private String observe(Row row, String subject) {
        String path = row.path().replace("{id}", "1").replace("/**", "/1");
        int status;
        try {
            status = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                            .request(HttpMethod.valueOf(row.method()), path).with(subject(subject)))
                    .andReturn().getResponse().getStatus();
        } catch (Exception e) {
            throw new AssertionError("request failed for " + row.label() + " as " + subject, e);
        }
        if (status == SentinelOracleConfig.SENTINEL_STATUS || (isActuator(row) && isActuatorOk(row, status))) {
            return "✓";
        }
        if (status == 401 || status == 403) {
            return "✗";
        }
        throw new AssertionError("unexpected HTTP " + status + " for " + row.label() + " as " + subject
                + " (handler " + row.handler() + ")");
    }

    private static boolean isActuator(Row row) {
        return row.handler().startsWith("actuator:");
    }

    /**
     * Actuator endpoints are not controllers, so the sentinel does not apply: they really answer, after the
     * security filter chain granted the request. The health sub-path row ({@code /actuator/health/**}) is requested as
     * {@code /actuator/health/1}, an unknown health component, which the endpoint answers with 404 once security let
     * it through. 401 and
     * 403 can only come from security, so 404 there still proves that the HTTP layer granted.
     */
    private static boolean isActuatorOk(Row row, int status) {
        return status == 200 || (status == 404 && row.path().endsWith("/**"));
    }

    private static RequestPostProcessor subject(String subject) {
        return switch (subject) {
            case "anon" -> SecurityMockMvcRequestPostProcessors.anonymous();
            case "auth" -> SecurityMockMvcRequestPostProcessors.user("u").authorities(new GrantedAuthority[0]);
            default -> SecurityMockMvcRequestPostProcessors.user("u")
                    .authorities(new SimpleGrantedAuthority(subject));
        };
    }
}
