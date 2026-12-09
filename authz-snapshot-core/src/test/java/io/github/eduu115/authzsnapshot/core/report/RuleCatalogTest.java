package io.github.eduu115.authzsnapshot.core.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.eduu115.authzsnapshot.core.model.Severity;
import java.util.List;
import org.junit.jupiter.api.Test;

class RuleCatalogTest {

    @Test
    void standardCatalogHasSevenRulesInOrder() {
        assertThat(RuleCatalog.standard().rules())
                .extracting(RuleDescriptor::id)
                .containsExactly("AZ001", "AZ002", "AZ003", "AZ004", "AZ005", "AZ006", "AZ007");
    }

    @Test
    void defaultSeveritiesFollowTheDesign() {
        RuleCatalog catalog = RuleCatalog.standard();
        assertThat(catalog.rules())
                .extracting(RuleDescriptor::defaultSeverity)
                .containsExactly(
                        Severity.WARNING,
                        Severity.ERROR,
                        Severity.INFO,
                        Severity.ERROR,
                        Severity.WARNING,
                        Severity.ERROR,
                        Severity.WARNING);
    }

    @Test
    void everyRuleHasCompleteTexts() {
        for (RuleDescriptor rule : RuleCatalog.standard().rules()) {
            assertThat(rule.name()).matches("[A-Z][A-Za-z]+");
            assertThat(rule.shortDescription()).endsWith(".").doesNotContain("\n");
            assertThat(rule.fullDescription()).hasSizeGreaterThan(100);
            assertThat(rule.help()).hasSizeGreaterThan(50);
        }
    }

    @Test
    void findAndIndexOf() {
        RuleCatalog catalog = RuleCatalog.standard();
        assertThat(catalog.find("AZ006")).map(RuleDescriptor::name).contains("SensitiveActuatorExposed");
        assertThat(catalog.find("AZ999")).isEmpty();
        assertThat(catalog.indexOf("AZ003")).isEqualTo(2);
        assertThat(catalog.indexOf("AZ999")).isEqualTo(-1);
    }

    @Test
    void catalogIsImmutable() {
        assertThatThrownBy(() -> RuleCatalog.standard().rules().clear())
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void rejectsDuplicateIds() {
        RuleDescriptor rule = RuleCatalog.standard().rules().get(0);
        assertThatThrownBy(() -> new RuleCatalog(List.of(rule, rule)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("AZ001");
    }

    @Test
    void descriptorValidatesItsId() {
        assertThatThrownBy(() -> new RuleDescriptor("X1", "n", "s", "f", "h", Severity.INFO))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RuleDescriptor("AZ001", null, "s", "f", "h", Severity.INFO))
                .isInstanceOf(NullPointerException.class);
    }
}
