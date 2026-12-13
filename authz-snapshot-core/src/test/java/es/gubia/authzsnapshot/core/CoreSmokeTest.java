package es.gubia.authzsnapshot.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class CoreSmokeTest {

    @Test
    void packageIsLoadable() {
        assertThat(getClass().getPackageName()).isEqualTo("es.gubia.authzsnapshot.core");
    }
}
