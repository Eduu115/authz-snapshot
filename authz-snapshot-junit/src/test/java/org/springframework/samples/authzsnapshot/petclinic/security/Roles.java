package org.springframework.samples.authzsnapshot.petclinic.security;

import org.springframework.stereotype.Component;

/** Petclinic's roles: a plain component with public final fields, neither a web nor a security type. */
@Component
public class Roles {
    public final String OWNER_ADMIN = "ROLE_OWNER_ADMIN";
    public final String VET_ADMIN = "ROLE_VET_ADMIN";
}
