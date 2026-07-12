package com.rms.restaurant_management_system.auth.services.impl;

import com.rms.restaurant_management_system.auth.DTO.TenantMembershipView;
import com.rms.restaurant_management_system.auth.exceptions.NoTenantAccessException;
import com.rms.restaurant_management_system.auth.model.Membership;
import com.rms.restaurant_management_system.auth.repositories.MemberShipRepository;
import com.rms.restaurant_management_system.auth.services.TenantResolutionService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
public class TenantResolutionServiceImpl implements TenantResolutionService {
    private final MemberShipRepository membershipRepository;

    public TenantResolutionServiceImpl(MemberShipRepository membershipRepository) {
        this.membershipRepository = membershipRepository;
    }

    /**
     * Lists every tenant the user belongs to, along with their role in each.
     * Used during login to decide whether the user needs to pick a tenant.
     */
    @Override
    @Transactional(readOnly = true)
    public List<TenantMembershipView> listMemberships(UUID userId) {
        return membershipRepository.findAllByUser_Id(userId).stream()
                .map(m -> new TenantMembershipView(
                        m.getTenant().getId(),
                        m.getTenant().getTenantName(),
                        m.getRole().getId(),
                        m.getRole().getRoleName()
                ))
                .toList();
    }

    /**
     * Returns the specific membership for a user+tenant pair.
     *
     * @throws NoTenantAccessException if the user has no membership in the requested tenant
     */
    @Override
    @Transactional(readOnly = true)
    public Membership requireMembership(UUID userId, UUID tenantId) {
        return membershipRepository.findByUser_IdAndTenant_Id(userId, tenantId)
                .orElseThrow(() -> new NoTenantAccessException(
                        "User " + userId + " has no access to tenant " + tenantId));
    }
}
