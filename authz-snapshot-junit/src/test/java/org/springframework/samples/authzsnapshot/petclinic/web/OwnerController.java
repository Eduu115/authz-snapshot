package org.springframework.samples.authzsnapshot.petclinic.web;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OwnerController implements OwnersApi {

    @Override
    @PreAuthorize("hasRole(@roles.OWNER_ADMIN)")
    public String list() {
        throw new IllegalStateException("the analysis never runs a controller body");
    }

    @Override
    @PreAuthorize("hasAnyRole(@roles.OWNER_ADMIN, @roles.VET_ADMIN)")
    public String get(Long id) {
        throw new IllegalStateException("the analysis never runs a controller body");
    }

    @Override
    @PreAuthorize("@ownership.check(#id)")
    public void delete(Long id) {
        throw new IllegalStateException("the analysis never runs a controller body");
    }

    @Override
    @PreAuthorize("hasRole(@hiddenRoles.SECRET)")
    public String hidden() {
        throw new IllegalStateException("the analysis never runs a controller body");
    }
}
