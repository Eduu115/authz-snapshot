package io.github.eduu115.authzsnapshot.golden.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class TypoController {

    @GetMapping("/api/typos")
    public String list() {
        throw ControllerBodyProbe.executed();
    }
}
