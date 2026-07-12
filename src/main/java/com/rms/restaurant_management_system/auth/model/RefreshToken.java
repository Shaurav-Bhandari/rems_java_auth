package com.rms.restaurant_management_system.auth.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.data.mongodb.core.mapping.Document;
import org.springframework.data.mongodb.core.index.Indexed;

import java.time.Instant;
import java.util.UUID;

@Getter @Setter
@AllArgsConstructor
@NoArgsConstructor
@Document(collation = "refresh_token")
public class RefreshToken {
    @Id
    private String id;

    /** SHA-256 hash of the raw token, never the raw value itself. Unique index doubles as the lookup path. */
    @Indexed(unique = true)
    private String tokenHash;

    private UUID userId;
    private UUID tenantId;

    /**
     * Groups every token produced by rotating one login session (one device/browser).
     * Revoking a family ends that session only — not the user's other active sessions.
     */
    private UUID familyId;

    private Instant issuedAt;

    /** TTL index: Mongo drops the document once wall-clock time passes the value stored here. */
    @Indexed(expireAfter = "0")
    private Instant expiresAt;

    private boolean revoked;
    private Instant revokedAt;

    public RefreshToken(String tokenHash, UUID userId, UUID tenantId, UUID familyId, Instant expiresAt) {
        this.tokenHash = tokenHash;
        this.userId = userId;
        this.tenantId = tenantId;
        this.familyId = familyId;
        this.issuedAt = Instant.now();
        this.expiresAt = expiresAt;
        this.revoked = false;
    }
}
