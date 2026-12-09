package io.github.eduu115.authzsnapshot.golden.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PublicController {

    @GetMapping("/public/hello")
    public String hello() {
        throw ControllerBodyProbe.executed();
    }

    @PostMapping("/public/feedback")
    public String feedback() {
        throw ControllerBodyProbe.executed();
    }
}
