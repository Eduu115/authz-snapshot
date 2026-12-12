package es.gubia.authzsnapshot.spike.automock;

import es.gubia.authzsnapshot.automock.AutomockApplication;
import org.springframework.boot.test.context.SpringBootTest;

/** Approach (a): customizer + filtered scan + no infrastructure auto-configuration. */
@SpringBootTest(classes = AutomockApplication.class)
@AutomockSlice(mode = AutomockSlice.Mode.FILTERED)
class FilteredSliceTest extends AbstractSliceChecks {}
