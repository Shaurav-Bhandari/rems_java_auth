package com.rms.restaurant_management_system.auth.enums;

public enum KeyStatus {
    /** Currently signs new tokens. Exactly one at a time. Published in JWKS. */
    ACTIVE,
    /** Demoted after rotation. No longer signs, but still published/accepted so already-issued tokens keep validating. */
    GRACE,
    /** Past the grace period. Not published, kept only for audit history. */
    RETIRED
}
