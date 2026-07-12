package com.rms.restaurant_management_system.auth.helpers;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Getter @Setter
@Component
@ConfigurationProperties(prefix = "iam.jwt")
public class IamJwtProperties {
    /** Included as `iss` in every token. Override per-deployment if this service is reused for a non-RMS product. */
    private String issuer = "bindu-iam";

    /** How long an access token is valid. Keep short — revocation depends on expiry + the jti blacklist, not this alone. */
    private Duration accessTokenTtl = Duration.ofMinutes(15);

    /**
     * How long a demoted (GRACE) signing key stays published/valid after rotation.
     * Must exceed accessTokenTtl plus expected clock skew between services, or a token
     * signed moments before rotation will fail verification before it naturally expires.
     */
    private Duration keyGracePeriod = Duration.ofHours(24);

}
