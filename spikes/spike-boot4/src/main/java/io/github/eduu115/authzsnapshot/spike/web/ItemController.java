package io.github.eduu115.authzsnapshot.spike.web;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/items")
public class ItemController {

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
    @PreAuthorize("hasRole('ADMIN') or #id == 42")
    public String delete(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @PostMapping
    @PreAuthorize("hasRole('TEACHER')")
    public String create() {
        throw ControllerBodyProbe.executed();
    }
}
