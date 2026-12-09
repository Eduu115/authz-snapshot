package org.springframework.boot.web.servlet.error;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Test double with the name and package of Spring Boot's controller. This module does not depend on Boot, and
 * discovery recognises Boot's error controller by name, so the test needs a class that answers to that name.
 */
@RestController
@RequestMapping("/error")
public class BasicErrorController {

    @RequestMapping
    public String error() {
        return "error";
    }
}
