package io.github.eduu115.authzsnapshot.nomethodsecurity.web;

import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Both methods look protected. Nothing enforces it, because method security is off. */
@RestController
@RequestMapping("/api/reports")
public class ReportController {

    @GetMapping("")
    @PreAuthorize("hasRole('ADMIN')")
    public String list() {
        throw new IllegalStateException("controller body executed");
    }

    @PostMapping("")
    @Secured("ROLE_EDITOR")
    public String create() {
        throw new IllegalStateException("controller body executed");
    }
}
