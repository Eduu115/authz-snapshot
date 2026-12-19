package es.gubia.authzsnapshot.junit.slice.beanrefs.web;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OwnerController {

    @GetMapping("/owners")
    @PreAuthorize("hasRole(@roles.OWNER_ADMIN)")
    public String list() {
        throw new IllegalStateException("the analysis never runs a controller body");
    }

    @GetMapping("/owners/{id}")
    @PreAuthorize("hasAnyRole(@roles.OWNER_ADMIN, @roles.VET_ADMIN)")
    public String get(@PathVariable Long id) {
        throw new IllegalStateException("the analysis never runs a controller body");
    }

    @DeleteMapping("/owners/{id}")
    @PreAuthorize("@ownership.check(#id)")
    public void delete(@PathVariable Long id) {
        throw new IllegalStateException("the analysis never runs a controller body");
    }

    @GetMapping("/owners/hidden")
    @PreAuthorize("hasRole(@hiddenRoles.SECRET)")
    public String hidden() {
        throw new IllegalStateException("the analysis never runs a controller body");
    }
}
