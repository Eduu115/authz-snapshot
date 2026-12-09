package io.github.eduu115.authzsnapshot.golden.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AdminController {

    @GetMapping("/admin/stats")
    public String stats() {
        throw ControllerBodyProbe.executed();
    }
}
