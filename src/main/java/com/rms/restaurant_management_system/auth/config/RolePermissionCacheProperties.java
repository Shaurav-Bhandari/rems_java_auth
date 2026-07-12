package com.rms.restaurant_management_system.auth.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Getter @Setter
@Component
@ConfigurationProperties(prefix = "iam.role-permission-cache")
public class RolePermissionCacheProperties {
    /** Redis key prefix for role-permission sets. */
    private String keyPrefix = "iam:role-perms:";

    /** How long a cached permission set stays valid before re-fetching from the database. */
    private Duration ttl = Duration.ofMinutes(15);
}
