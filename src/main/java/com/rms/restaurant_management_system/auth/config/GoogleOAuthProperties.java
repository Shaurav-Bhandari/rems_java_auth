package com.rms.restaurant_management_system.auth.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.List;

@Getter @Setter
@Component
@ConfigurationProperties(prefix = "iam.oauth.google")
public class GoogleOAuthProperties {
    /** Google OAuth Client ID — must match the audience in the ID token. */
    private String clientId;

    /** Google's JWKS endpoint for verifying ID token signatures. */
    private String jwksUri = "https://www.googleapis.com/oauth2/v3/certs";

    /** Google's token info endpoint (fallback verification). */
    private String tokenInfoUri = "https://oauth2.googleapis.com/tokeninfo";

    /** Accepted issuers for Google ID tokens. */
    private List<String> acceptedIssuers = List.of(
            "accounts.google.com",
            "https://accounts.google.com"
    );
}
