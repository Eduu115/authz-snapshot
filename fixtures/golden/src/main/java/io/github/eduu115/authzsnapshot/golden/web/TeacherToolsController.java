package io.github.eduu115.authzsnapshot.golden.web;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/tools")
@PreAuthorize("hasRole('TEACHER')")
public class TeacherToolsController {

    @GetMapping("/grader")
    public String grader() {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/open")
    @PreAuthorize("isAuthenticated()")
    public String open() {
        throw ControllerBodyProbe.executed();
    }
}
