package es.gubia.authzsnapshot.junit.slice.beanrefs.service;

import org.springframework.stereotype.Component;

/** Called, not read ({@code @ownership.check(#id)}): the analysis never calls it, so the slice leaves it out. */
@Component("ownership")
public class OwnershipChecker {
    public boolean check(Long id) {
        return false;
    }
}
