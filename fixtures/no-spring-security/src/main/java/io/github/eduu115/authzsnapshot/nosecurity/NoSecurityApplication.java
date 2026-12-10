package io.github.eduu115.authzsnapshot.nosecurity;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/** A web application without Spring Security on the classpath. */
@SpringBootApplication
public class NoSecurityApplication {

    public static void main(String[] args) {
        SpringApplication.run(NoSecurityApplication.class, args);
    }
}
