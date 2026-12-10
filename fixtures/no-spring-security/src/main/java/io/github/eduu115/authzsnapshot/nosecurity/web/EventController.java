package io.github.eduu115.authzsnapshot.nosecurity.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class EventController {

    @GetMapping("/stats")
    public String stats() {
        throw new IllegalStateException("controller body executed");
    }

    @PostMapping("/events")
    public String record() {
        throw new IllegalStateException("controller body executed");
    }
}
