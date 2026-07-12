package com.rms.restaurant_management_system.auth.DTO;

import java.util.UUID;

public record TenantMembershipView(UUID tenantId, String tenantName, UUID roleId, String roleName) {
}
