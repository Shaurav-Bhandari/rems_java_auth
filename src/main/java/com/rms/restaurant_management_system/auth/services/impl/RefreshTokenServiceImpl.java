package com.rms.restaurant_management_system.auth.services.impl;

import com.rms.restaurant_management_system.auth.config.IssuedRefreshToken;
import com.rms.restaurant_management_system.auth.config.RefreshTokenProperties;
import com.rms.restaurant_management_system.auth.exceptions.InvalidRefreshTokenException;
import com.rms.restaurant_management_system.auth.exceptions.TokenReuseDetectedException;
import com.rms.restaurant_management_system.auth.model.RefreshToken;
import com.rms.restaurant_management_system.auth.repositories.RefreshTokenRepository;
import com.rms.restaurant_management_system.auth.services.RefreshTokenService;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;


/**
 * Refresh tokens are opaque random strings, not JWTs — there's nothing to verify a signature
 * on, so a plain indexed hash lookup is both simpler and faster than parsing/verifying a
 * second JWT on every refresh call.
 *
 * Hashed with SHA-256, not bcrypt/Argon2: the raw token is 256 bits of SecureRandom, not a
 * human-chosen password, so there's no brute-force-guessing risk to slow down for. A fast
 * hash also keeps the unique index usable for an exact-match lookup — a slow, salted hash
 * would force a full scan to find a match.
 *
 * Rotation follows the family pattern: every refresh call retires the presented token and
 * issues a new one under the same familyId. If a retired token is ever presented again,
 * that's a replay of a stolen token, so the entire family gets revoked, forcing that device
 * to log in again — see {@link TokenReuseDetectedException}.
 */
@Service
public class RefreshTokenServiceImpl implements RefreshTokenService {
    private static final SecureRandom RANDOM = new SecureRandom();

    private final RefreshTokenRepository repository;
    private final RefreshTokenProperties properties;


    public RefreshTokenServiceImpl(RefreshTokenRepository repository, RefreshTokenProperties properties) {
        this.repository = repository;
        this.properties = properties;
    }

    /** Starts a brand-new session/device chain. Call this at login. */
    @Override
    public IssuedRefreshToken issue(UUID userId, UUID tenantId) {
        return issueForFamily(
                userId,
                tenantId,
                UUID.randomUUID()
        );
    }

    /**
     * Exchanges a presented refresh token for a new one.
     *
     * @throws InvalidRefreshTokenException if the token is unknown or expired
     * @throws TokenReuseDetectedException  if the token was already used/revoked — the family is revoked before this throws
     */
    @Override
    public IssuedRefreshToken rotate(String presentedRawToken) {
        String hash = hash(presentedRawToken);
        RefreshToken existing = repository.findByTokenHash(hash)
                .orElseThrow(() -> new InvalidRefreshTokenException("Unknown refresh token"));

        if (existing.isRevoked()) {
            revokeFamily(existing.getFamilyId());
            throw new TokenReuseDetectedException(existing.getFamilyId());
        }
        if (existing.getExpiresAt().isBefore(Instant.now())) {
            throw new InvalidRefreshTokenException("Refresh token expired");
        }

        existing.setRevoked(true);
        existing.setRevokedAt(Instant.now());
        repository.save(existing);

        return issueForFamily(existing.getUserId(), existing.getTenantId(), existing.getFamilyId());
    }

    /** Ends one session/device — normal logout. Leaves the user's other active sessions alone. */
    @Override
    public void revoke(String presentedRawToken) {
        repository.findByTokenHash(hash(presentedRawToken))
                .ifPresent(token -> revokeFamily(token.getFamilyId()));
    }

    /* TODO: this is not wrapped in a Mongo multi-document transaction — that requires a
       replica set, which most local/dev Mongo instances aren't. In production, run Mongo
       as a replica set (standard for any real deployment) and this becomes a safe upgrade
       to @Transactional if you want the multi-doc revoke to be atomic. */
    private void revokeFamily(UUID familyId) {
        List<RefreshToken> tokens = repository.findAllByFamilyId(familyId);
        Instant now = Instant.now();
        tokens.forEach(t -> {
            t.setRevoked(true);
            t.setRevokedAt(now);
        });
        repository.saveAll(tokens);
    }

    private IssuedRefreshToken issueForFamily(UUID userId, UUID tenantId, UUID familyId) {
        String rawToken = generateRawToken();
        Instant expiresAt = Instant.now().plus(properties.getTtl());

        repository.save(new RefreshToken(hash(rawToken), userId, tenantId, familyId, expiresAt));

        return new IssuedRefreshToken(rawToken, expiresAt);
    }

    private String generateRawToken() {
        byte[] bytes = new byte[32]; // 256 bits
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String hash(String rawToken) {
        try {
            byte[] hashed = MessageDigest.getInstance("SHA-256")
                    .digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
