package com.rms.restaurant_management_system.auth.exceptions;

public class InvalidPreAuthTokenException extends RuntimeException {
    public InvalidPreAuthTokenException(String message) {
        super(message);
    }
}
