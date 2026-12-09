package io.github.eduu115.authzsnapshot.golden.web;

import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/items")
public class ItemController {

    @GetMapping("")
    public String list() {
        throw ControllerBodyProbe.executed();
    }

    @PostMapping("")
    @PreAuthorize("hasRole('TEACHER')")
    public String create() {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/stats")
    @IsAdmin
    public String stats() {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/{id}")
    public String get(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAnyRole('TEACHER','ADMIN')")
    public String update(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN') or @itemSecurity.isOwner(#id, authentication)")
    public String delete(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/{id}/audit")
    @RolesAllowed("ADMIN")
    public String audit(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/{id}/draft")
    @PostAuthorize("returnObject.owner == authentication.name")
    public Item draft(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/{id}/progress")
    @PreAuthorize("hasRole('STUDENT')")
    public String progress(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @PatchMapping("/{id}/publish")
    @Secured("ROLE_ADMIN")
    public String publish(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }
}
