package com.rms.restaurant_management_system.auth.model;


import com.rms.restaurant_management_system.auth.enums.KeyStatus;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

@Getter @Setter
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "signing_key")
public class SigningKey {
    @Id
    @Column(name = "key_id", nullable = false, updatable = false)
    private String kId;

    @Column(name = "algorithm", nullable = false)
    private String algorithm = "RS256";

    // columnDefinition = "TEXT" is deliberate: plain @Lob on a String maps to Postgres `oid`
    // (large object) by default in Hibernate, which behaves very differently from a normal
    // column (separate storage, needs vacuuming, breaks simple SELECTs). TEXT avoids that trap.
    @Column(name = "public_key_pem", nullable = false, columnDefinition = "TEXT")
    private String publicKeyPem;

    /**
     * AES-256-GCM encrypted, base64-encoded PKCS8 private key. Never leaves this service.
     */
    @Column(name = "encrypted_private_key", nullable = false, columnDefinition = "TEXT")
    private String encryptedPrivateKey;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private KeyStatus status;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "activated_at")
    private Instant activatedAt;

    /**
     * When this key was demoted ACTIVE -> GRACE. Retirement timing is based on this, not createdAt.
     */
    @Column(name = "graced_at")
    private Instant gracedAt;

    @Column(name = "retired_at")
    private Instant retiredAt;

    public SigningKey(String kid, String publicKeyPem, String encryptedPrivateKey, KeyStatus status) {
        this.kId = kid;
        this.publicKeyPem = publicKeyPem;
        this.encryptedPrivateKey = encryptedPrivateKey;
        this.status = status;
        this.createdAt = Instant.now();
    }
}
