package io.github.eduu115.authzsnapshot.automock.web;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(IllegalStateException.class)
    ResponseEntity<String> onIllegalState(IllegalStateException e) {
        return ResponseEntity.internalServerError().body(e.getMessage());
    }
}
