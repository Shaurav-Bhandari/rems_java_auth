package com.rms.restaurant_management_system.auth.services.impl;

import com.rms.restaurant_management_system.auth.DTO.RegisterRequest;
import com.rms.restaurant_management_system.auth.enums.Provider;
import com.rms.restaurant_management_system.auth.enums.UserType;
import com.rms.restaurant_management_system.auth.model.Membership;
import com.rms.restaurant_management_system.auth.model.Role;
import com.rms.restaurant_management_system.auth.model.Tenants;
import com.rms.restaurant_management_system.auth.model.User;
import com.rms.restaurant_management_system.auth.repositories.MemberShipRepository;
import com.rms.restaurant_management_system.auth.repositories.RoleRepository;
import com.rms.restaurant_management_system.auth.repositories.TenantRepository;
import com.rms.restaurant_management_system.auth.repositories.UserRepository;
import com.rms.restaurant_management_system.auth.services.UserService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

@Service
public class UserServiceImpl implements UserService {

    /** The well-known role name auto-assigned when a user self-registers and gets their personal tenant. */
    private static final String DEFAULT_OWNER_ROLE = "OWNER";

    private final UserRepository userRepository;
    private final TenantRepository tenantRepository;
    private final RoleRepository roleRepository;
    private final MemberShipRepository memberShipRepository;
    private final PasswordEncoder passwordEncoder;

    public UserServiceImpl(UserRepository userRepository,
                           TenantRepository tenantRepository,
                           RoleRepository roleRepository,
                           MemberShipRepository memberShipRepository,
                           PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.tenantRepository = tenantRepository;
        this.roleRepository = roleRepository;
        this.memberShipRepository = memberShipRepository;
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * Registers a new user with LOCAL provider and provisions a personal tenant.
     *
     * <p>The full registration flow in a single transaction:
     * <ol>
     *   <li>Create the {@link User} (inactive until email verification)</li>
     *   <li>Create a personal {@link Tenants} named "{firstName}'s Workspace"</li>
     *   <li>Find (or create) the default {@code OWNER} {@link Role}</li>
     *   <li>Create a {@link Membership} linking user → tenant → role</li>
     * </ol>
     *
     * <p>This guarantees that every registered user has at least one tenant membership,
     * so {@code LoginSessionService.beginSession()} will never hit the zero-membership
     * dead end.
     *
     * @throws IllegalArgumentException if the email is already registered
     */
    @Override
    @Transactional
    public User registerUser(RegisterRequest request) {
        if (userRepository.existsByEmail(request.email())) {
            throw new IllegalArgumentException("Email already registered: " + request.email());
        }

        // 1. Create user
        User user = new User();
        user.setEmail(request.email());
        user.setFirstName(request.firstName());
        user.setMiddleName(request.middleName());
        user.setLastName(request.lastName());
        user.setPassword(passwordEncoder.encode(request.password()));
        user.setProvider(Provider.LOCAL);
        user.setUserType(UserType.EXTERNAL);
        user.setActive(false);
        user = userRepository.save(user);

        // 2. Create personal tenant
        Tenants personalTenant = new Tenants();
        personalTenant.setTenantName(request.firstName() + "'s Workspace");
        personalTenant.setEnabled(true);
        personalTenant = tenantRepository.save(personalTenant);

        // 3. Find or create the default OWNER role
        Role ownerRole = findOrCreateDefaultRole();

        // 4. Create membership: user → tenant → role
        Membership membership = new Membership();
        membership.setUser(user);
        membership.setTenant(personalTenant);
        membership.setRole(ownerRole);
        memberShipRepository.save(membership);

        return user;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<User> findByEmail(String email) {
        return userRepository.findUsersByEmail(email);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<User> findById(UUID id) {
        return userRepository.findById(id);
    }

    /**
     * Activates a user so they can log in. In a full implementation, this
     * would be called after email verification.
     */
    @Override
    @Transactional
    public User activateUser(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));
        user.setActive(true);
        return userRepository.save(user);
    }

    /**
     * Finds the default OWNER role, or creates it if this is a fresh deployment
     * with no roles seeded yet. The OWNER role starts with no permissions — an
     * admin assigns permissions to it later (or a Flyway migration pre-seeds them).
     */
    private Role findOrCreateDefaultRole() {
        return roleRepository.findRoleByRoleName(DEFAULT_OWNER_ROLE)
                .orElseGet(() -> {
                    Role role = new Role();
                    role.setRoleName(DEFAULT_OWNER_ROLE);
                    role.setDescription("Default owner role for personal workspaces");
                    role.setActive(true);
                    return roleRepository.save(role);
                });
    }
}
