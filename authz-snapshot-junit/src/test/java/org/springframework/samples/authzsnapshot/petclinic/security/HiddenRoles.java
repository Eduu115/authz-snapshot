package org.springframework.samples.authzsnapshot.petclinic.security;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Read by a rule, but its profile is never active: the application has no such bean, and neither has the slice. */
@Component
@Profile("never-active")
public class HiddenRoles {
    public final String SECRET = "ROLE_SECRET";
}
