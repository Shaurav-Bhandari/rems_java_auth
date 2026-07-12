package com.rms.restaurant_management_system.auth.config;

import java.util.UUID;

public record RefreshTokenLookup(UUID userId, UUID tenantId, UUID familyId) {
}
