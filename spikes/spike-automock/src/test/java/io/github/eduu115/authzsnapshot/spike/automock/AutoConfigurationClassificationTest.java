package io.github.eduu115.authzsnapshot.spike.automock;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Prints which auto-configurations the infrastructure pattern removes and which it keeps, for the results document. */
class AutoConfigurationClassificationTest {

    @Test
    void classification() {
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        List<String> all = AutomockContextCustomizer.allAutoConfigurations(loader);
        List<String> excluded = AutomockContextCustomizer.infrastructureAutoConfigurations(loader);
        List<String> kept = all.stream().filter(name -> !excluded.contains(name)).toList();
        System.out.println("OBS|Classification|total|" + all.size() + "|excluded|" + excluded.size() + "|kept|" + kept.size());
        excluded.forEach(name -> System.out.println("OBS|Classification|excluded|" + name));
        kept.forEach(name -> System.out.println("OBS|Classification|kept|" + name));
        assertThat(excluded).anyMatch(name -> name.endsWith("DataSourceAutoConfiguration"));
        assertThat(kept).anyMatch(name -> name.endsWith("SecurityAutoConfiguration"));
    }
}
