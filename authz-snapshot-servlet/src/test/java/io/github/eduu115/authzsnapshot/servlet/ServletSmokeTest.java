package io.github.eduu115.authzsnapshot.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ServletSmokeTest {

    @Test
    void packageIsLoadable() {
        assertThat(getClass().getPackageName()).isEqualTo("io.github.eduu115.authzsnapshot.servlet");
    }
}
