package io.github.eduu115.authzsnapshot.servlet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.SubjectKind;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

class SyntheticAuthenticationsTest {

    @Test
    void anonymousIsAnAnonymousToken() {
        Authentication auth = SyntheticAuthentications.forSubject(Subject.anonymous());

        assertThat(auth).isInstanceOf(AnonymousAuthenticationToken.class);
        assertThat(auth.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ANONYMOUS");
    }

    @Test
    void authenticatedHasNoAuthorities() {
        Authentication auth = SyntheticAuthentications.forSubject(Subject.authenticated());

        assertThat(auth.isAuthenticated()).isTrue();
        assertThat(auth.getName()).isEqualTo(SyntheticAuthentications.USERNAME);
        assertThat(auth.getAuthorities()).isEmpty();
    }

    @Test
    void authoritySubjectHasExactlyThatAuthority() {
        Authentication auth = SyntheticAuthentications.forSubject(Subject.authority("ROLE_ADMIN"));

        assertThat(auth.isAuthenticated()).isTrue();
        assertThat(auth.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN");
    }

    @Test
    void customSubjectsAreNotSupportedYet() {
        assertThatThrownBy(() -> SyntheticAuthentications.forSubject(new Subject(SubjectKind.CUSTOM, "owner")))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
