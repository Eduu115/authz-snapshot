package io.github.eduu115.authzsnapshot.automock.web;

import io.github.eduu115.authzsnapshot.automock.service.AuthService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService auth;

    public AuthController(AuthService auth) {
        this.auth = auth;
    }

    @PostMapping("/login")
    public String login() {
        throw ControllerBodyProbe.executed();
    }
}
