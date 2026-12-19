package org.springframework.samples.authzsnapshot.petclinic.web;

import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

/** Like petclinic's OpenAPI-generated {@code OwnersApi}: the mappings live on the interface, the rules on the class. */
public interface OwnersApi {

    @GetMapping("/owners")
    String list();

    @GetMapping("/owners/{id}")
    String get(@PathVariable("id") Long id);

    @DeleteMapping("/owners/{id}")
    void delete(@PathVariable("id") Long id);

    @GetMapping("/owners/hidden")
    String hidden();
}
