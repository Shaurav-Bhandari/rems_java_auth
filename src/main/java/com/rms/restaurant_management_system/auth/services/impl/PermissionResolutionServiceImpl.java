package com.rms.restaurant_management_system.auth.services.impl;

import com.rms.restaurant_management_system.auth.model.Permissions;
import com.rms.restaurant_management_system.auth.model.Role;
import com.rms.restaurant_management_system.auth.repositories.RoleRepository;
import com.rms.restaurant_management_system.auth.services.PermissionResolutionService;
import com.rms.restaurant_management_system.auth.services.RolePermissionCache;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class PermissionResolutionServiceImpl implements PermissionResolutionService {
    private final RolePermissionCache cache;
    private final RoleRepository roleRepository;

    public PermissionResolutionServiceImpl(RolePermissionCache cache, RoleRepository roleRepository) {
        this.cache = cache;
        this.roleRepository = roleRepository;
    }

    @Override
    @Transactional(readOnly = true)
    public Set<String> resolveForRole(UUID roleId) {
        return cache.get(roleId).orElseGet(() -> {
            Set<String> resolved = computeFromDatabase(roleId);
            cache.put(roleId, resolved);
            return resolved;
        });
    }

    @Override
    @Transactional(readOnly = true)
    public Set<String> resolveAudienceForRole(Collection<UUID> roleIds) {
        return roleIds.stream()
                .flatMap(id -> resolveForRole(id).stream())
                .collect(Collectors.toUnmodifiableSet());
    }

    @Transactional(readOnly = true)
    public boolean hasPermission(UUID roleId, String permission) {
        return resolveForRole(roleId).contains(permission);
    }

    /**
     * Loads a role from the database and flattens its direct permissions into a set of
     * permission name strings. This is the cache-miss path — the result gets cached by
     * {@link #resolveForRole} so this only runs once per role until eviction.
     *
     * The permission name format is "{product_name}:{permission_name}" to namespace
     * permissions across products. The product name portion also doubles as the JWT
     * audience — see {@link #resolveAudienceForRole}.
     */
    private Set<String> computeFromDatabase(UUID roleId) {
        Role role = roleRepository.findById(roleId)
                .orElseThrow(() -> new IllegalArgumentException("Role not found: " + roleId));

        return role.getPermissions().stream()
                .map(this::toQualifiedPermissionName)
                .collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Builds a qualified permission name: "{productName}:{permissionName}".
     * This namespaces permissions across products and makes the product name
     * extractable from the permission set (useful for deriving JWT audience).
     */
    private String toQualifiedPermissionName(Permissions permission) {
        String productName = permission.getProduct() != null
                ? permission.getProduct().getProductName()
                : "unknown";
        return productName + ":" + permission.getPermissionName();
    }
}
