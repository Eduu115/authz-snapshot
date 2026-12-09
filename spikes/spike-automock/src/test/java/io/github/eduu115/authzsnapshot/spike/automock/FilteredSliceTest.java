package io.github.eduu115.authzsnapshot.spike.automock;

import io.github.eduu115.authzsnapshot.automock.AutomockApplication;
import org.springframework.boot.test.context.SpringBootTest;

/** Approach (a): customizer + filtered scan + no infrastructure auto-configuration. */
@SpringBootTest(classes = AutomockApplication.class)
@AutomockSlice(mode = AutomockSlice.Mode.FILTERED)
class FilteredSliceTest extends AbstractSliceChecks {}
