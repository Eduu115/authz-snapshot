package io.github.eduu115.authzsnapshot.spike.automock;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.automock.AutomockApplication;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

/** The fixture is a real microservice: without infrastructure and without the slice it does not start. */
class BaselineNeedsInfrastructureTest {

    @Test
    void theApplicationDoesNotStartWithoutInfrastructure() {
        long start = System.nanoTime();
        ConnectionSentinel control = new ConnectionSentinel();
        Throwable failure = null;
        ConfigurableApplicationContext context = null;
        try {
            context = new SpringApplicationBuilder(AutomockApplication.class)
                    .web(WebApplicationType.NONE)
                    .run(
                            "--spring.main.banner-mode=off",
                            // positive control: the sentinel must see a connection when the application does connect
                            "--spring.datasource.url=jdbc:postgresql://127.0.0.1:" + control.port() + "/orders");
        } catch (Throwable e) {
            failure = e;
        } finally {
            if (context != null) {
                context.close();
            }
        }
        System.out.println("OBS|Baseline|failed-after-ms|" + (System.nanoTime() - start) / 1_000_000);
        assertThat(failure).as("plain startup must fail").isNotNull();
        Throwable root = failure;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        System.out.println("OBS|Baseline|root-cause|" + root);
        System.out.println("OBS|Baseline|connections-seen-by-sentinel|" + control.accepted());
        assertThat(control.accepted()).as("the sentinel detects real connection attempts").isPositive();
    }
}
