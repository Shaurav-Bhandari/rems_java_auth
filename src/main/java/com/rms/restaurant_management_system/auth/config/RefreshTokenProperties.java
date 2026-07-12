package com.rms.restaurant_management_system.auth.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Getter @Setter
@Component
@ConfigurationProperties(prefix = "iam.refresh-token")
public class RefreshTokenProperties {
    /** How long a refresh token — and its rotated successors — stays valid before requiring a fresh login. */
    private Duration ttl = Duration.ofDays(30);
}
