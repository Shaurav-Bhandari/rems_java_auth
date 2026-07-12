package com.rms.restaurant_management_system.auth.exceptions;

public class NoTenantAccessException extends RuntimeException {
    public NoTenantAccessException(String message) {
        super(message);
    }
}
