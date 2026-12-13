package es.gubia.authzsnapshot.spike.automock;

import es.gubia.authzsnapshot.automock.AutomockApplication;
import es.gubia.authzsnapshot.automock.config.KafkaConfig;
import es.gubia.authzsnapshot.automock.service.OrderEventsListener;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;

/**
 * Approach (a) without the component filter, and without the one thing it cannot survive (the {@code @EnableKafka}
 * configuration and its listener), to see how far the full scan gets.
 */
@SpringBootTest(classes = FullWithoutListenerTest.Application.class)
@AutomockSlice(mode = AutomockSlice.Mode.FULL)
class FullWithoutListenerTest extends AbstractSliceChecks {

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @ComponentScan(
            basePackageClasses = AutomockApplication.class,
            excludeFilters = {
                @ComponentScan.Filter(type = FilterType.CUSTOM, classes = TypeExcludeFilter.class),
                @ComponentScan.Filter(
                        type = FilterType.ASSIGNABLE_TYPE,
                        classes = {AutomockApplication.class, KafkaConfig.class, OrderEventsListener.class})
            })
    static class Application {}
}
