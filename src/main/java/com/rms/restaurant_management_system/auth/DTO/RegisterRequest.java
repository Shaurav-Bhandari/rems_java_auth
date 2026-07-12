package com.rms.restaurant_management_system.auth.DTO;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @NotBlank @Email String email,
        @NotBlank String firstName,
        String middleName,
        @NotBlank String lastName,
        @NotBlank @Size(min = 8, message = "Password must be at least 8 characters") String password
) {}
