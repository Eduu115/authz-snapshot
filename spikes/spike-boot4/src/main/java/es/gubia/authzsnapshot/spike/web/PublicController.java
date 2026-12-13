package es.gubia.authzsnapshot.spike.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PublicController {

    @GetMapping("/public/hello")
    public String hello() {
        throw ControllerBodyProbe.executed();
    }
}
