package com.cdac.api.model;

/**
 * Application roles. The name is stored in auth.users.role and emitted as the JWT
 * {@code role} claim, which the gateway and every service use for RBAC. Keep in sync with
 * each service's {@code security.Role}.
 */
public enum Role {
    PATIENT,
    DOCTOR,
    RECEPTIONIST,
    ADMIN
}
