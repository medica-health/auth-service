package com.cdac.api.admin;

import com.cdac.api.admin.AdminUserRequests.CreateUserRequest;
import com.cdac.api.admin.AdminUserRequests.UpdateUserRequest;
import com.cdac.api.auth.AuthService;
import com.cdac.api.auth.dto.UserResponse;
import com.cdac.api.dto.PageResponse;
import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import com.cdac.api.repository.RefreshTokenRepository;
import com.cdac.api.repository.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

/** Identity administration (FR-AUTH-10). Domain admin (verification, stats) is in other services. */
@Service
public class AdminUserService {

    static final int MAX_PAGE_SIZE = 100;

    private final UserRepository users;
    private final RefreshTokenRepository refreshTokens;
    private final PasswordEncoder passwordEncoder;
    private final AuthService authService;

    public AdminUserService(UserRepository users, RefreshTokenRepository refreshTokens,
                            PasswordEncoder passwordEncoder, AuthService authService) {
        this.users = users;
        this.refreshTokens = refreshTokens;
        this.passwordEncoder = passwordEncoder;
        this.authService = authService;
    }

    /** Filter by role, enabled and {@code q} (name or email contains, case-insensitive); newest first. */
    @Transactional(readOnly = true)
    public PageResponse<UserResponse> list(Role role, Boolean enabled, String q, int page, int size) {
        Specification<User> spec = (root, query, cb) -> cb.conjunction();
        if (role != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("role"), role));
        }
        if (enabled != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("enabled"), enabled));
        }
        if (q != null && !q.isBlank()) {
            String like = "%" + q.trim().toLowerCase(Locale.ROOT)
                    .replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
            spec = spec.and((root, query, cb) -> cb.or(
                    cb.like(cb.lower(root.get("fullName")), like, '\\'),
                    cb.like(root.get("email"), like, '\\')));
        }
        PageRequest pageable = PageRequest.of(Math.max(page, 0), Math.clamp(size, 1, MAX_PAGE_SIZE),
                Sort.by(Sort.Direction.DESC, "createdAt"));
        return PageResponse.of(users.findAll(spec, pageable), UserResponse::from);
    }

    @Transactional(readOnly = true)
    public UserResponse get(UUID id) {
        return UserResponse.from(find(id));
    }

    /**
     * Creates any role (staff accounts, or a doctor/patient on someone's behalf). The account is
     * email-verified because an admin vouched for it. Without a password, a set-password link is emailed.
     */
    @Transactional
    public UserResponse create(CreateUserRequest request) {
        String email = request.email().trim().toLowerCase(Locale.ROOT);
        if (users.existsByEmail(email)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account with this email already exists");
        }
        boolean invite = request.password() == null || request.password().isBlank();
        User user = new User();
        user.setFullName(request.fullName().trim());
        user.setEmail(email);
        user.setPhone(blankToNull(request.phone()));
        user.setRole(request.role());
        user.setEnabled(true);
        user.setEmailVerified(true);
        // An unguessable password nobody knows until the invite link sets a real one
        // (64 hex chars: BCrypt rejects more than 72 bytes).
        String password = invite
                ? UUID.randomUUID().toString().replace("-", "") + UUID.randomUUID().toString().replace("-", "")
                : request.password();
        user.setPasswordHash(passwordEncoder.encode(password));
        try {
            user = users.saveAndFlush(user);
        } catch (DataIntegrityViolationException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account with this email already exists");
        }
        if (invite) {
            authService.sendAccountInvite(user);
        }
        return UserResponse.from(user);
    }

    /**
     * Changes role, enabled, name or phone. Disabling or changing the role revokes every refresh
     * token, so it takes effect within one access-token lifetime. An admin can't disable or demote
     * themselves, and the last enabled ADMIN can't be removed (both 409).
     */
    @Transactional
    public UserResponse update(UUID id, UpdateUserRequest request, UUID actingAdminId) {
        User user = find(id);
        boolean roleChanges = request.role() != null && request.role() != user.getRole();
        boolean disables = Boolean.FALSE.equals(request.enabled()) && user.isEnabled();

        if ((roleChanges || disables) && user.getId().equals(actingAdminId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "You can't disable or change the role of your own account");
        }
        if ((roleChanges || disables) && user.getRole() == Role.ADMIN && user.isEnabled()
                && users.countByRoleAndEnabledTrue(Role.ADMIN) <= 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "The last enabled admin can't be disabled or demoted");
        }

        if (request.role() != null) user.setRole(request.role());
        if (request.enabled() != null) user.setEnabled(request.enabled());
        if (request.fullName() != null) user.setFullName(request.fullName().trim());
        if (request.phone() != null) user.setPhone(blankToNull(request.phone()));

        if (roleChanges || disables) {
            refreshTokens.revokeAllForUser(user.getId(), Instant.now());
        }
        return UserResponse.from(user);
    }

    /** "Log out everywhere" for one user. Returns how many sessions were revoked. */
    @Transactional
    public int revokeSessions(UUID id) {
        find(id);
        return refreshTokens.revokeAllForUser(id, Instant.now());
    }

    private User find(UUID id) {
        return users.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
