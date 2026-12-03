package com.cdac.api.internal;

import com.cdac.api.dto.ApiResponse;
import com.cdac.api.exception.ResourceNotFoundException;
import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import com.cdac.api.repository.UserRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * The internal user directory (design document 7.0 and 9.3). auth-service owns identities, and no other
 * service reads the {@code auth} schema (SRS 2.5, 7): they call these endpoints instead.
 * API-key protected by {@link InternalApiConfig}; never routed by the gateway.
 *
 * <table>
 *   <caption>Endpoints</caption>
 *   <tr><th>Method and path</th><th>Called by</th></tr>
 *   <tr><td>GET /api/internal/users/{id}</td><td>every service (names, contact details, role, enabled)</td></tr>
 *   <tr><td>GET /api/internal/users/by-email?email=</td><td>user-service (front-desk lookup, FR-PAT-4)</td></tr>
 *   <tr><td>POST /api/internal/users/batch {@code { ids }}</td><td>list pages that need many names at once</td></tr>
 *   <tr><td>GET /api/internal/users/search?role=&amp;q=</td><td>clinic-doctor-service (doctor search by name)</td></tr>
 * </table>
 * Never returns the password hash.
 */
@RestController
@RequestMapping("/api/internal/users")
public class InternalUserController {

    private static final int MAX_BATCH = 200;

    private final UserRepository users;

    public InternalUserController(UserRepository users) {
        this.users = users;
    }

    @GetMapping("/{id}")
    public ApiResponse<UserSummary> byId(@PathVariable UUID id) {
        return ApiResponse.ok("User", users.findById(id).map(UserSummary::of)
                .orElseThrow(() -> new ResourceNotFoundException("User not found")));
    }

    @GetMapping("/by-email")
    public ApiResponse<UserSummary> byEmail(@RequestParam String email) {
        return ApiResponse.ok("User", users.findByEmail(email.trim().toLowerCase(Locale.ROOT)).map(UserSummary::of)
                .orElseThrow(() -> new ResourceNotFoundException("User not found")));
    }

    @PostMapping("/batch")
    public ApiResponse<List<UserSummary>> batch(@Valid @RequestBody BatchRequest request) {
        return ApiResponse.ok("Users", users.findAllById(request.ids()).stream().map(UserSummary::of).toList());
    }

    /** Ids of users with this role whose name contains {@code q} (case-insensitive), at most 500. */
    @GetMapping("/search")
    public ApiResponse<List<UUID>> search(@RequestParam Role role, @RequestParam String q) {
        return ApiResponse.ok("Users", users.searchIdsByRoleAndName(role, q.trim()));
    }

    /** The public part of an auth.users row. Field names match the clients in the other services. */
    public record UserSummary(UUID id, String email, String fullName, String phone, Role role,
                              boolean enabled, boolean emailVerified) {
        static UserSummary of(User u) {
            return new UserSummary(u.getId(), u.getEmail(), u.getFullName(), u.getPhone(), u.getRole(),
                    u.isEnabled(), u.isEmailVerified());
        }
    }

    public record BatchRequest(@NotNull @Size(max = MAX_BATCH) List<@NotNull UUID> ids) {
    }
}
