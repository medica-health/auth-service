package com.cdac.api.admin;

import com.cdac.api.model.Role;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** Request bodies for {@code /api/admin/users}. */
public final class AdminUserRequests {

    private AdminUserRequests() {
    }

    /**
     * POST /api/admin/users. {@code password} is optional: without it the user gets an emailed
     * set-password link instead.
     */
    public record CreateUserRequest(
            @NotBlank @Size(max = 150) String fullName,
            @NotBlank @Email @Size(max = 254) String email,
            @Pattern(regexp = "^[+0-9 ()-]{7,20}$", message = "must be a valid phone number") String phone,
            @NotNull Role role,
            @Size(min = 8, max = 72)
            @Pattern(regexp = "^(?=.*[A-Za-z])(?=.*\\d).+$", message = "must contain at least one letter and one digit")
            String password) {
    }

    /** PATCH /api/admin/users/{id}. Only the fields that are present change. */
    public record UpdateUserRequest(
            Role role,
            Boolean enabled,
            @Size(min = 1, max = 150) String fullName,
            @Pattern(regexp = "^[+0-9 ()-]{7,20}$", message = "must be a valid phone number") String phone) {
    }
}
