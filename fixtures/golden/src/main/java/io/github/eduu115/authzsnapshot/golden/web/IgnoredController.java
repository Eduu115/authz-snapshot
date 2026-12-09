package io.github.eduu115.authzsnapshot.golden.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class IgnoredController {

    @GetMapping("/ignored/ping")
    public String ping() {
        throw ControllerBodyProbe.executed();
    }
}
