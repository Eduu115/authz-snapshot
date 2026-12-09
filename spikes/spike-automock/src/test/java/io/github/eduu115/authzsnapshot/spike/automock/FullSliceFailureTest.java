package io.github.eduu115.authzsnapshot.spike.automock;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.automock.AutomockApplication;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestContextManager;

/** Approach (a) without the component filter: the whole application is scanned, mocks fill the gaps. */
class FullSliceFailureTest {

    @SpringBootTest(classes = AutomockApplication.class)
    @AutomockSlice(mode = AutomockSlice.Mode.FULL)
    static class FullApplication {}

    @Test
    void fullScanFailsOnTheNamedKafkaContainerFactory() {
        long start = System.nanoTime();
        Throwable failure = org.junit.jupiter.api.Assertions.assertThrows(
                Throwable.class, () -> new TestContextManager(FullApplication.class).getTestContext().getApplicationContext());
        Throwable root = failure;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        System.out.println("OBS|FullSliceFailureTest|failed-after-ms|" + (System.nanoTime() - start) / 1_000_000);
        System.out.println("OBS|FullSliceFailureTest|root-cause|" + root);
        assertThat(String.valueOf(root.getMessage())).contains("kafkaListenerContainerFactory");
    }
}
