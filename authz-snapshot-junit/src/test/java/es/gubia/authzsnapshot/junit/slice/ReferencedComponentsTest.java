package es.gubia.authzsnapshot.junit.slice;

import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.junit.AuthzSnapshotTest;
import es.gubia.authzsnapshot.servlet.AnalysisResult;
import es.gubia.authzsnapshot.servlet.AuthzAnalyzer;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.context.annotation.AnnotatedBeanDefinitionReader;
import org.springframework.mock.web.MockServletContext;
import org.springframework.samples.authzsnapshot.petclinic.PetClinicApplication;
import org.springframework.samples.authzsnapshot.petclinic.security.Roles;
import org.springframework.samples.authzsnapshot.petclinic.security.VetRoles;
import org.springframework.samples.authzsnapshot.petclinic.web.OwnerController;
import org.springframework.samples.authzsnapshot.petclinic.web.VetController;
import org.springframework.web.context.support.GenericWebApplicationContext;

/**
 * The slice of a plain {@code @AuthzSnapshotTest} on an application laid out like spring-petclinic-rest, where
 * {@code @PreAuthorize("hasRole(@roles.OWNER_ADMIN)")} reads a {@code roles} component that is neither a web nor a
 * security type. The application sits under {@code org.springframework.samples}, like petclinic's: the first version of
 * the slice skipped every class in {@code org.springframework.*} as Spring's own and kept nothing there. The context is
 * built the way Spring Boot builds it for the test (customizer first, then the
 * application class), without Spring Boot's application runner, so this runs on every Spring line the build covers.
 */
class ReferencedComponentsTest {

    private static final Subject ANON = Subject.anonymous();
    private static final Subject AUTH = Subject.authenticated();
    private static final Subject OWNER_ADMIN = Subject.authority("ROLE_OWNER_ADMIN");
    private static final Subject VET_ADMIN = Subject.authority("ROLE_VET_ADMIN");
    private static final Subject VET = Subject.authority("ROLE_VET");

    @AuthzSnapshotTest
    static class Plain {}

    private static GenericWebApplicationContext start() {
        GenericWebApplicationContext context = new GenericWebApplicationContext(new MockServletContext());
        new AuthzSnapshotTestContextCustomizerFactory()
                .createContextCustomizer(Plain.class, List.of())
                .customizeContext(context, null);
        new AnnotatedBeanDefinitionReader(context).register(PetClinicApplication.class);
        context.refresh();
        return context;
    }

    @Test
    void componentsThatSecurityExpressionsReadAreKeptSoTheirRulesAreDecided() {
        try (GenericWebApplicationContext context = start()) {
            assertThat(context.getBean("roles")).isInstanceOf(Roles.class);
            assertThat(context.getBean("vetRoles"))
                    .as("read through a composed annotation")
                    .isInstanceOf(VetRoles.class);
            assertThat(Mockito.mockingDetails(context.getBean("roles")).isMock())
                    .isFalse();

            AnalysisResult result = AuthzAnalyzer.analyze(context);
            assertThat(result.matrix().subjects()).contains(OWNER_ADMIN, VET_ADMIN, VET);
            assertThat(verdicts(result, "GET /owners"))
                    .isEqualTo(row(Verdict.DENY, Verdict.DENY, Verdict.ALLOW, Verdict.DENY, Verdict.DENY));
            assertThat(verdicts(result, "GET /owners/{id}"))
                    .isEqualTo(row(Verdict.DENY, Verdict.DENY, Verdict.ALLOW, Verdict.ALLOW, Verdict.DENY));
            assertThat(verdicts(result, "GET /vets"))
                    .as("on the class")
                    .isEqualTo(row(Verdict.DENY, Verdict.DENY, Verdict.DENY, Verdict.ALLOW, Verdict.DENY));
            assertThat(verdicts(result, "GET /vets/me"))
                    .as("through @IsVet")
                    .isEqualTo(row(Verdict.DENY, Verdict.DENY, Verdict.DENY, Verdict.DENY, Verdict.ALLOW));
            assertThat(result.warnings())
                    .noneMatch(warning -> warning.contains("@roles.") || warning.contains("@vetRoles."));
        }
    }

    @Test
    void calledBeansUnreadComponentsAndComponentsTheApplicationWouldNotLoadStayOut() {
        try (GenericWebApplicationContext context = start()) {
            assertThat(context.containsBean("ownership")).as("only called").isFalse();
            assertThat(context.containsBean("visitService"))
                    .as("never mentioned")
                    .isFalse();
            assertThat(context.containsBean("hiddenRoles"))
                    .as("its profile is not active")
                    .isFalse();

            AnalysisResult result = AuthzAnalyzer.analyze(context);
            assertThat(verdicts(result, "DELETE /owners/{id}").get(OWNER_ADMIN)).isEqualTo(Verdict.CONDITIONAL);
            assertThat(verdicts(result, "GET /owners/hidden").get(OWNER_ADMIN)).isEqualTo(Verdict.REVIEW);
            assertThat(result.warnings()).anyMatch(warning -> warning.contains("@hiddenRoles.SECRET"));
        }
    }

    @Test
    void theNamesComeFromClassMethodAndComposedAnnotationsAndOnlyFromReads() {
        assertThat(ReferencedComponents.readBeanNames(List.of(OwnerController.class, VetController.class)))
                .containsExactlyInAnyOrder("roles", "hiddenRoles", "vetRoles");
    }

    private static Map<Subject, Verdict> row(Verdict anon, Verdict auth, Verdict owner, Verdict vetAdmin, Verdict vet) {
        Map<Subject, Verdict> row = new LinkedHashMap<>();
        row.put(ANON, anon);
        row.put(AUTH, auth);
        row.put(OWNER_ADMIN, owner);
        row.put(VET_ADMIN, vetAdmin);
        row.put(VET, vet);
        return row;
    }

    private static Map<Subject, Verdict> verdicts(AnalysisResult result, String key) {
        AccessRow row = result.matrix().rows().stream()
                .filter(candidate -> candidate.endpoint().key().equals(key))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no row " + key + " in "
                        + result.matrix().rows().stream()
                                .map(r -> r.endpoint().key())
                                .collect(Collectors.joining(", "))));
        Map<Subject, Verdict> picked = new LinkedHashMap<>();
        for (Subject subject : List.of(ANON, AUTH, OWNER_ADMIN, VET_ADMIN, VET)) {
            picked.put(subject, row.verdicts().get(subject));
        }
        return picked;
    }
}
