package com.rms.restaurant_management_system.auth.services;

import com.rms.restaurant_management_system.auth.model.SigningKey;
import com.nimbusds.jose.jwk.RSAKey;

import java.util.List;
import java.util.Optional;

/**
 * Manages RSA signing-key lifecycle: generation, rotation, grace period, retirement.
 *
 * Key states:
 * <ul>
 *   <li><b>ACTIVE</b> — exactly one at a time; signs new tokens; published in JWKS</li>
 *   <li><b>GRACE</b> — demoted after rotation; no longer signs but still published/accepted
 *       so already-issued tokens keep validating</li>
 *   <li><b>RETIRED</b> — past the grace period; not published, kept for audit only</li>
 * </ul>
 */
public interface JwtKeyService {
    /** Returns the current ACTIVE key (with private material) for signing new tokens. Auto-provisions on fresh deployment. */
    RSAKey getActiveSigningKey();

    /** Looks up a key by kid. Returns public-only key if ACTIVE or GRACE; empty if RETIRED or unknown. */
    Optional<RSAKey> getVerificationKey(String kid);

    /** Returns all ACTIVE + GRACE keys (public only) for the JWKS endpoint. */
    List<RSAKey> getPublishableKeys();

    /** Demotes the current ACTIVE key to GRACE, generates a new ACTIVE key. */
    SigningKey rotateSigningKey();

    /** Scheduled task: retires GRACE keys whose grace period has elapsed. */
    void retireExpiredGraceKeys();
}
