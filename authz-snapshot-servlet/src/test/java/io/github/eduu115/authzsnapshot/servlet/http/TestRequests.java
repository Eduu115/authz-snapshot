package io.github.eduu115.authzsnapshot.servlet.http;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import jakarta.servlet.ServletContext;
import java.util.List;
import java.util.stream.Collectors;
import org.springframework.mock.web.MockHttpServletRequest;

/** Test helpers: synthetic requests in the MockMvc shape, and the usual subjects. */
final class TestRequests {

    /** In the order {@code Subject} sorts: anon, auth, then the authorities alphabetically. */
    static final List<Subject> SUBJECTS = List.of(
            Subject.anonymous(),
            Subject.authenticated(),
            Subject.authority("ROLE_ADMIN"),
            Subject.authority("ROLE_STUDENT"),
            Subject.authority("ROLE_TEACHER"),
            Subject.authority("SCOPE_x"));

    private TestRequests() {}

    /** What MockMvc builds: {@code servletPath=""}, {@code pathInfo=path}, the application's own servlet context. */
    static MockHttpServletRequest request(ServletContext servletContext, String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest(servletContext, method, path);
        request.setServletPath("");
        request.setPathInfo(path);
        return request;
    }

    /** One symbol per subject, in {@link #SUBJECTS} order. */
    static String cells(HttpLayerResult result) {
        return result.verdicts().values().stream().map(Verdict::symbol).collect(Collectors.joining());
    }
}
