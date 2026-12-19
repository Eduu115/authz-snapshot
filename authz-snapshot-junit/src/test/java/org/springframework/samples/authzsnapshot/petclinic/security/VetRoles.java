package org.springframework.samples.authzsnapshot.petclinic.security;

import org.springframework.stereotype.Component;

/** Read only through a composed annotation, {@code @IsVet}. */
@Component
public class VetRoles {
    public final String VET = "VET";
}
