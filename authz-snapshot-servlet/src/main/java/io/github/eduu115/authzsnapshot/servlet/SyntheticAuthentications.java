package io.github.eduu115.authzsnapshot.servlet;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import java.util.List;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * The synthetic caller for each subject. The HTTP layer and the method layer both use this class, so both layers judge
 * exactly the same caller, and so does the golden oracle.
 *
 * <ul>
 *   <li>{@code anon}: an {@link AnonymousAuthenticationToken} with {@code ROLE_ANONYMOUS}, like Spring's own anonymous
 *       filter.
 *   <li>{@code auth}: an authenticated user with no authorities at all.
 *   <li>an authority subject: an authenticated user with exactly that one authority. The role hierarchy is not
 *       expanded here: Spring applies it itself when the real managers run.
 * </ul>
 */
public final class SyntheticAuthentications {

    /** Principal name of every synthetic authenticated caller. */
    public static final String USERNAME = "authz-snapshot-user";

    /** Key of the synthetic anonymous token. */
    public static final String ANONYMOUS_KEY = "authz-snapshot";

    private SyntheticAuthentications() {}

    public static Authentication forSubject(Subject subject) {
        return switch (subject.kind()) {
            case ANONYMOUS ->
                new AnonymousAuthenticationToken(
                        ANONYMOUS_KEY, "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
            case AUTHENTICATED -> UsernamePasswordAuthenticationToken.authenticated(USERNAME, null, List.of());
            case AUTHORITY ->
                UsernamePasswordAuthenticationToken.authenticated(
                        USERNAME, null, List.of(new SimpleGrantedAuthority(subject.name())));
            case CUSTOM ->
                throw new UnsupportedOperationException("Custom subjects are not supported yet: " + subject.name());
        };
    }
}
