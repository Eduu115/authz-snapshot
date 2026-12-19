package es.gubia.authzsnapshot.junit.slice.beanrefs.security;

import org.springframework.stereotype.Component;

/** Read only through a composed annotation, {@code @IsVet}. */
@Component
public class VetRoles {
    public final String VET = "VET";
}
