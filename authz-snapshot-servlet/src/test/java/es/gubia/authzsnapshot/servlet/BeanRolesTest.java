package es.gubia.authzsnapshot.servlet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;

import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * Roles named through beans and static fields, the way spring-petclinic-rest writes them:
 * {@code @PreAuthorize("hasRole(@roles.OWNER_ADMIN)")} with a {@code roles} component of {@code public final String}
 * fields. The roles must become columns, and every certain cell must match what real requests get through MockMvc (the
 * oracle). A mocked bean and a missing one must be {@code !}, never a guessed ✓ or ✗.
 */
class BeanRolesTest {

    private static final Subject ANON = Subject.anonymous();
    private static final Subject AUTH = Subject.authenticated();
    private static final Subject ADMIN = Subject.authority("ROLE_ADMIN");
    private static final Subject OWNER_ADMIN = Subject.authority("ROLE_OWNER_ADMIN");
    private static final Subject VET_ADMIN = Subject.authority("ROLE_VET_ADMIN");
    private static final Subject SCOPE = Subject.authority("SCOPE_pets");

    /** Controller bodies count their runs: the analysis must never run one. */
    static final AtomicInteger BODIES = new AtomicInteger();

    /** Like petclinic's {@code Roles}: public final fields. Plus a getter and an array. */
    public static class Roles {
        public final String OWNER_ADMIN = "ROLE_OWNER_ADMIN";
        public final String VET_ADMIN = "ROLE_VET_ADMIN";
        public final String[] ALL_ADMINS = {"OWNER_ADMIN", "VET_ADMIN"};

        public String getScope() {
            return "SCOPE_pets";
        }
    }

    /** A real bean whose dependency was mocked: the mock is met halfway through the read. */
    public static class Holder {
        public final Roles roles = Mockito.mock(Roles.class);
    }

    public static final class StaticRoles {
        public static final String ADMIN = "ADMIN";

        private StaticRoles() {}
    }

    @EnableWebSecurity
    @EnableWebMvc
    @EnableMethodSecurity
    static class App {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.authorizeHttpRequests(rules -> rules.anyRequest().authenticated())
                    .csrf(csrf -> csrf.disable());
            return http.build();
        }

        @Bean
        Roles roles() {
            return new Roles();
        }

        /** What a test slice gives for a bean nobody provides. */
        @Bean
        Roles mockedRoles() {
            return Mockito.mock(Roles.class);
        }

        @Bean
        Holder holder() {
            return new Holder();
        }

        @Bean
        PetController petController() {
            return new PetController();
        }
    }

    @RestController
    static class PetController {
        @GetMapping("/owners")
        @PreAuthorize("hasRole(@roles.OWNER_ADMIN)")
        String owners() {
            return body();
        }

        @GetMapping("/vets")
        @PreAuthorize("hasAnyRole(@roles.OWNER_ADMIN, @roles.VET_ADMIN)")
        String vets() {
            return body();
        }

        @GetMapping("/visits")
        @PreAuthorize("hasAnyRole(@roles.ALL_ADMINS)")
        String visits() {
            return body();
        }

        @GetMapping("/specialties")
        @PreAuthorize("hasRole(T(es.gubia.authzsnapshot.servlet.BeanRolesTest.StaticRoles).ADMIN)")
        String specialties() {
            return body();
        }

        @GetMapping("/pets")
        @PreAuthorize("hasAuthority(@roles.scope)")
        String pets() {
            return body();
        }

        @GetMapping("/owners/{id}")
        @PreAuthorize("hasRole(@roles.OWNER_ADMIN) or #id == 1")
        String owner(@PathVariable Long id) {
            return body();
        }

        @GetMapping("/mocked")
        @PreAuthorize("hasRole(@mockedRoles.OWNER_ADMIN)")
        String mocked() {
            return body();
        }

        @GetMapping("/held")
        @PreAuthorize("hasRole(@holder.roles.VET_ADMIN)")
        String held() {
            return body();
        }

        @GetMapping("/missing")
        @PreAuthorize("hasRole(@nowhere.OWNER_ADMIN)")
        String missing() {
            return body();
        }

        private static String body() {
            BODIES.incrementAndGet();
            return "ok";
        }
    }

    private AnnotationConfigWebApplicationContext context;
    private AnalysisResult result;

    @BeforeEach
    void start() {
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(App.class);
        context.refresh();
        BODIES.set(0);
        result = AuthzAnalyzer.analyze(context, "petclinic-like");
    }

    @AfterEach
    void stop() {
        context.close();
    }

    @Test
    void rolesReadFromBeansAndStaticFieldsAreColumns() {
        assertThat(result.matrix().subjects()).containsExactly(ANON, AUTH, ADMIN, OWNER_ADMIN, VET_ADMIN, SCOPE);
        assertThat(BODIES).hasValue(0);
    }

    @Test
    void springDecidesWithTheRealValues() {
        // anon, auth, ROLE_ADMIN, ROLE_OWNER_ADMIN, ROLE_VET_ADMIN, SCOPE_pets
        assertThat(cells("GET /owners")).isEqualTo("✗✗✗✓✗✗");
        assertThat(cells("GET /vets")).isEqualTo("✗✗✗✓✓✗");
        assertThat(cells("GET /visits")).isEqualTo("✗✗✗✓✓✗");
        assertThat(cells("GET /specialties")).isEqualTo("✗✗✓✗✗✗");
        assertThat(cells("GET /pets")).isEqualTo("✗✗✗✗✗✓");
        assertThat(row("GET /owners").explanation())
                .isEqualTo("http c1 any request authenticated · @PreAuthorize(hasRole(@roles.OWNER_ADMIN))");
    }

    @Test
    void aReadNextToAnArgumentStaysConditional() {
        assertThat(cells("GET /owners/{id}")).isEqualTo("✗?????");
    }

    @Test
    void aMockedOrMissingBeanIsReviewWithAWarningNamingIt() {
        // anon is denied by the HTTP layer, whatever the bean says
        assertThat(cells("GET /mocked")).isEqualTo("✗!!!!!");
        assertThat(cells("GET /missing")).isEqualTo("✗!!!!!");
        assertThat(cells("GET /held")).isEqualTo("✗!!!!!");
        assertThat(result.warnings())
                .anySatisfy(warning -> assertThat(warning)
                        .contains("`@mockedRoles.OWNER_ADMIN`", "bean 'mockedRoles'", "Mockito mock"))
                .anySatisfy(warning -> assertThat(warning).contains("`@nowhere.OWNER_ADMIN`", "nowhere"))
                .anySatisfy(warning ->
                        assertThat(warning).contains("`@holder.roles.VET_ADMIN`", "property 'roles'", "Mockito mock"));
        assertThat(result.warnings()).noneMatch(warning -> warning.contains("@roles."));
    }

    /** Every certain cell against a real request: 200 is ✓, 401 and 403 are ✗. */
    @Test
    void everyCertainCellMatchesARealRequest() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(springSecurity())
                .build();
        int checked = 0;
        List<String> mismatches = new ArrayList<>();
        for (AccessRow row : result.matrix().rows()) {
            for (Map.Entry<Subject, Verdict> cell : row.verdicts().entrySet()) {
                if (cell.getValue() != Verdict.ALLOW && cell.getValue() != Verdict.DENY) {
                    continue;
                }
                String path = row.endpoint().path().replace("{id}", "2");
                int status = mvc.perform(MockMvcRequestBuilders.get(path).with(as(cell.getKey())))
                        .andReturn()
                        .getResponse()
                        .getStatus();
                Verdict observed = status == 200 ? Verdict.ALLOW : status == 401 || status == 403 ? Verdict.DENY : null;
                checked++;
                if (observed != cell.getValue()) {
                    mismatches.add(row.endpoint().key() + " as " + cell.getKey().name() + ": snapshot "
                            + cell.getValue().symbol() + ", HTTP " + status);
                }
            }
        }
        assertThat(checked).isGreaterThan(30);
        assertThat(mismatches).isEmpty();
    }

    private static RequestPostProcessor as(Subject subject) {
        if (subject.equals(ANON)) {
            return SecurityMockMvcRequestPostProcessors.anonymous();
        }
        if (subject.equals(AUTH)) {
            return SecurityMockMvcRequestPostProcessors.user("u").authorities(new GrantedAuthority[0]);
        }
        return SecurityMockMvcRequestPostProcessors.user("u").authorities(new SimpleGrantedAuthority(subject.name()));
    }

    private String cells(String key) {
        Map<Subject, Verdict> verdicts = new LinkedHashMap<>();
        for (Subject subject : result.matrix().subjects()) {
            verdicts.put(subject, row(key).verdict(subject));
        }
        return verdicts.values().stream().map(Verdict::symbol).collect(Collectors.joining());
    }

    private AccessRow row(String key) {
        List<AccessRow> rows = result.matrix().rows().stream()
                .filter(row -> row.endpoint().key().equals(key))
                .toList();
        assertThat(rows).as("rows for %s", key).hasSize(1);
        return rows.get(0);
    }
}
