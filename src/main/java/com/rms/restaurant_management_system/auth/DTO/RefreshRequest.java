package com.rms.restaurant_management_system.auth.DTO;

import jakarta.validation.constraints.NotBlank;

public record RefreshRequest(
        @NotBlank String refreshToken
) {}
