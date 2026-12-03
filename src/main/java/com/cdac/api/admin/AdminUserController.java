package com.cdac.api.admin;

import com.cdac.api.admin.AdminUserRequests.CreateUserRequest;
import com.cdac.api.admin.AdminUserRequests.UpdateUserRequest;
import com.cdac.api.auth.dto.UserResponse;
import com.cdac.api.dto.ApiResponse;
import com.cdac.api.dto.PageResponse;
import com.cdac.api.model.Role;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

/**
 * Account administration (FR-AUTH-10). Every endpoint requires {@code ROLE_ADMIN}
 * (SecurityConfig: {@code /api/admin/**}). The gateway routes {@code /api/admin/users/**} here.
 * Domain administration (doctor verification, receptionist assignments, stats) lives in the
 * other services; this controller only manages identities.
 */
@RestController
@RequestMapping("/api/admin/users")
public class AdminUserController {

    private final AdminUserService service;

    public AdminUserController(AdminUserService service) {
        this.service = service;
    }

    /** GET /api/admin/users?role=&amp;enabled=&amp;q=&amp;page=&amp;size= (size max 100), newest first. */
    @GetMapping
    public ResponseEntity<ApiResponse<PageResponse<UserResponse>>> list(
            @RequestParam(required = false) Role role,
            @RequestParam(required = false) Boolean enabled,
            @RequestParam(required = false) String q,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return ResponseEntity.ok(ApiResponse.ok("Users", service.list(role, enabled, q, page, size)));
    }

    @GetMapping("/{id}")
    public ResponseEntity<ApiResponse<UserResponse>> get(@PathVariable UUID id) {
        return ResponseEntity.ok(ApiResponse.ok("User", service.get(id)));
    }

    /** 201 with the user; 409 for a taken email. Without a password, a set-password link is emailed. */
    @PostMapping
    public ResponseEntity<ApiResponse<UserResponse>> create(@Valid @RequestBody CreateUserRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("User created", service.create(request)));
    }

    /** Role, enabled, name, phone. 409 for self-demotion or removing the last enabled admin. */
    @PatchMapping("/{id}")
    public ResponseEntity<ApiResponse<UserResponse>> update(@PathVariable UUID id,
                                                            @Valid @RequestBody UpdateUserRequest request,
                                                            @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(ApiResponse.ok("User updated",
                service.update(id, request, UUID.fromString(jwt.getSubject()))));
    }

    /** "Log out everywhere" for this user. */
    @PostMapping("/{id}/revoke-sessions")
    public ResponseEntity<ApiResponse<Map<String, Integer>>> revokeSessions(@PathVariable UUID id) {
        return ResponseEntity.ok(ApiResponse.ok("Sessions revoked", Map.of("revoked", service.revokeSessions(id))));
    }
}
