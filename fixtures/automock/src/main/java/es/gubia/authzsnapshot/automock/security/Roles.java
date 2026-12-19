package es.gubia.authzsnapshot.automock.security;

import org.springframework.stereotype.Component;

/**
 * Like spring-petclinic-rest's {@code Roles}: a plain component, neither a web nor a security type, read from
 * {@code @PreAuthorize} as {@code @roles.AUDITOR}.
 */
@Component
public class Roles {
    public final String AUDITOR = "ROLE_AUDITOR";
}
