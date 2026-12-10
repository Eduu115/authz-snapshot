package io.github.eduu115.authzsnapshot.automock.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** Settings of the token filter. There is no default secret: the real service gets it from the environment. */
@ConfigurationProperties("app.jwt")
public class JwtProperties {

    private Duration expiry = Duration.ofHours(1);
    private String issuer = "orders-service";
    private String secret;

    public Duration getExpiry() {
        return expiry;
    }

    public void setExpiry(Duration expiry) {
        this.expiry = expiry;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }
}
