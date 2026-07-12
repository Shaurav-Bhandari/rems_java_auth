package com.rms.restaurant_management_system.auth.services;

import com.rms.restaurant_management_system.auth.DTO.RegisterRequest;
import com.rms.restaurant_management_system.auth.model.User;

import java.util.Optional;
import java.util.UUID;

/**
 * User lifecycle management — registration, lookup, activation.
 */
public interface UserService {
    /**
     * Registers a new user with LOCAL provider. Hashes the password with BCrypt
     * before persisting. The user is created in an inactive state.
     *
     * @throws IllegalArgumentException if the email is already registered
     */
    User registerUser(RegisterRequest request);

    Optional<User> findByEmail(String email);

    Optional<User> findById(UUID id);

    /**
     * Marks a user as active so they can log in. Typically called after
     * email verification (not yet implemented).
     */
    User activateUser(UUID userId);
}
