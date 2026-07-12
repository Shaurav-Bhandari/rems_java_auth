package com.rms.restaurant_management_system.auth.config;

import java.time.Instant;

/** The raw token to hand to the client — the only place it exists outside a hash. */
public record IssuedRefreshToken(String rawToken, Instant expiresAt) {}