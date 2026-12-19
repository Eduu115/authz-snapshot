package org.springframework.samples.authzsnapshot.petclinic.web;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@PreAuthorize("hasRole(@roles.VET_ADMIN)")
public class VetController {

    @GetMapping("/vets")
    public String list() {
        throw new IllegalStateException("the analysis never runs a controller body");
    }

    @GetMapping("/vets/me")
    @IsVet
    public String me() {
        throw new IllegalStateException("the analysis never runs a controller body");
    }
}
