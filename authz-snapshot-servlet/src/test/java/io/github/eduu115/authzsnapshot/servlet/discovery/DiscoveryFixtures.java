package io.github.eduu115.authzsnapshot.servlet.discovery;

import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerResponse;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/** Controllers and configuration shared by the discovery tests. Plain Spring, no Spring Boot. */
final class DiscoveryFixtures {

    private DiscoveryFixtures() {}

    @RestController
    @RequestMapping("/api/items")
    public static class ItemController {

        @GetMapping("/{id}")
        public String byLong(@PathVariable("id") Long id) {
            return "";
        }

        @GetMapping("/primitive/{count}")
        public String byInt(@PathVariable("count") int count) {
            return "";
        }

        @GetMapping("/uuid/{uuid}")
        public String byUuid(@PathVariable("uuid") UUID uuid) {
            return "";
        }

        @GetMapping("/name/{name}")
        public String byName(@PathVariable("name") String name) {
            return "";
        }

        @GetMapping("/{id}/parts/{partId}")
        public String twoVariables(@PathVariable("id") Long id, @PathVariable("partId") UUID partId) {
            return "";
        }

        @GetMapping("/files/**")
        public String files() {
            return "";
        }

        @GetMapping("/code/{code:[A-Z]{3}}")
        public String regexSatisfiable(@PathVariable("code") String code) {
            return "";
        }

        @GetMapping("/odd/{value:zzz\\d}")
        public String regexUnsatisfiable(@PathVariable("value") String value) {
            return "";
        }

        @GetMapping("/{id:\\d+}/regex-number")
        public String regexNumber(@PathVariable("id") Long id) {
            return "";
        }

        @GetMapping("/rest/{*path}")
        public String captureRest() {
            return "";
        }

        @GetMapping("/a*b/x?z")
        public String wildcards() {
            return "";
        }
    }

    @RestController
    public static class MethodSetController {

        /** No method: GET, POST, PUT, PATCH and DELETE, one row each. */
        @RequestMapping("/any")
        public String any() {
            return "";
        }

        /** Declared HEAD counts, because it is declared. */
        @RequestMapping(
                path = "/declared",
                method = {RequestMethod.GET, RequestMethod.HEAD, RequestMethod.OPTIONS})
        public String declared() {
            return "";
        }

        @GetMapping(path = "/negotiated", produces = "text/plain")
        public String plain() {
            return "";
        }

        @GetMapping(path = "/negotiated", produces = "application/json")
        public String json() {
            return "";
        }

        @PostMapping("/")
        public String root() {
            return "";
        }
    }

    /** Not a {@code @Controller}: only {@link AdminOnlyMapping} registers it. */
    public static class UnmarkedController {

        @GetMapping("/second/mapping")
        public String second() {
            return "";
        }
    }

    /** A second handler mapping bean; discovery must not stop at {@code requestMappingHandlerMapping}. */
    public static class AdminOnlyMapping extends RequestMappingHandlerMapping {

        @Override
        protected boolean isHandler(Class<?> beanType) {
            return beanType == UnmarkedController.class;
        }
    }

    @RestController
    public static class SecuredController {

        @GetMapping("/secured/hello")
        @PreAuthorize("hasRole('ADMIN')")
        public String hello() {
            return "";
        }
    }

    @Configuration
    @EnableWebMvc
    @EnableMethodSecurity
    public static class WebConfig {

        @Bean
        ItemController itemController() {
            return new ItemController();
        }

        @Bean
        MethodSetController methodSetController() {
            return new MethodSetController();
        }

        @Bean
        SecuredController securedController() {
            return new SecuredController();
        }

        @Bean
        org.springframework.boot.web.servlet.error.BasicErrorController basicErrorController() {
            return new org.springframework.boot.web.servlet.error.BasicErrorController();
        }

        @Bean
        UnmarkedController unmarkedController() {
            return new UnmarkedController();
        }

        @Bean
        AdminOnlyMapping adminOnlyMapping() {
            AdminOnlyMapping mapping = new AdminOnlyMapping();
            mapping.setOrder(-1);
            return mapping;
        }

        @Bean
        RouterFunction<ServerResponse> routes() {
            return RouterFunctions.route()
                    .GET("/rf/hello", request -> ServerResponse.ok().build())
                    .nest(
                            org.springframework.web.servlet.function.RequestPredicates.path("/rf/nested"),
                            builder -> builder.POST(
                                    "/items/{id}",
                                    request -> ServerResponse.ok().build()))
                    .build();
        }
    }
}
