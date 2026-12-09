package io.github.eduu115.authzsnapshot.golden.config;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component("itemSecurity")
public class ItemSecurity {

    public boolean isOwner(Long id, Authentication authentication) {
        return false;
    }
}
