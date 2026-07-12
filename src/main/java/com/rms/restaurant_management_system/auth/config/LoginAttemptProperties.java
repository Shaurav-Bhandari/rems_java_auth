package com.rms.restaurant_management_system.auth.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Getter @Setter
@Component
@ConfigurationProperties(prefix = "iam.login-attempt")
public class LoginAttemptProperties {
    /** Maximum failed attempts before the account is locked. */
    private int maxAttempts = 5;

    /** How long the lockout lasts after maxAttempts is exceeded. */
    private Duration lockoutDuration = Duration.ofMinutes(15);
}
