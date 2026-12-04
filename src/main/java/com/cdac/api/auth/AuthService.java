package com.cdac.api.auth;

import com.cdac.api.auth.dto.AuthResponse;
import com.cdac.api.auth.dto.LoginRequest;
import com.cdac.api.auth.dto.RegisterRequest;
import com.cdac.api.auth.dto.UserResponse;
import com.cdac.api.model.EmailVerificationToken;
import com.cdac.api.model.OneTimeToken;
import com.cdac.api.model.PasswordResetToken;
import com.cdac.api.model.RefreshToken;
import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import com.cdac.api.notify.NotificationClient;
import com.cdac.api.repository.EmailVerificationTokenRepository;
import com.cdac.api.repository.PasswordResetTokenRepository;
import com.cdac.api.repository.RefreshTokenRepository;
import com.cdac.api.repository.UserRepository;
import com.cdac.api.security.JwtService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

/**
 * Accounts and tokens (SRS 4.1, design 9.3). Access tokens are short-lived JWTs; refresh tokens
 * are opaque, stored only as SHA-256 hashes, rotated on every use and grouped in families so a
 * reused (stolen) token revokes the whole login (FR-AUTH-5).
 */
@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    static final String INVALID_LOGIN = "Invalid email or password";
    static final String INVALID_REFRESH = "Invalid or expired refresh token";

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordResetTokenRepository resetTokenRepository;
    private final EmailVerificationTokenRepository verificationTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final NotificationClient notifications;
    private final Duration refreshTtl;
    private final Duration resetTtl;
    private final Duration verificationTtl;
    private final Duration inviteTtl;
    private final String appBaseUrl;
    /** A real BCrypt hash, so a login for an unknown email costs the same as a wrong password. */
    private final String dummyHash;

    public AuthService(UserRepository userRepository,
                       RefreshTokenRepository refreshTokenRepository,
                       PasswordResetTokenRepository resetTokenRepository,
                       EmailVerificationTokenRepository verificationTokenRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       NotificationClient notifications,
                       @Value("${app.jwt.refresh-token-ttl:7d}") Duration refreshTtl,
                       @Value("${app.auth.reset-token-ttl:30m}") Duration resetTtl,
                       @Value("${app.auth.verification-token-ttl:24h}") Duration verificationTtl,
                       @Value("${app.auth.invite-token-ttl:72h}") Duration inviteTtl,
                       @Value("${app.base-url:http://localhost:3000}") String appBaseUrl) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.resetTokenRepository = resetTokenRepository;
        this.verificationTokenRepository = verificationTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.notifications = notifications;
        this.refreshTtl = refreshTtl;
        this.resetTtl = resetTtl;
        this.verificationTtl = verificationTtl;
        this.inviteTtl = inviteTtl;
        this.appBaseUrl = appBaseUrl.endsWith("/") ? appBaseUrl.substring(0, appBaseUrl.length() - 1) : appBaseUrl;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /** FR-AUTH-1, 2, 3: self-registration as PATIENT or DOCTOR, then a verification email. */
    @Transactional
    public AuthResponse register(RegisterRequest request, String ip, String userAgent) {
        String email = normalizeEmail(request.email());
        if (request.role() != Role.PATIENT && request.role() != Role.DOCTOR) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only PATIENT and DOCTOR accounts can self-register");
        }
        if (userRepository.existsByEmail(email)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account with this email already exists");
        }

        User user = new User();
        user.setFullName(request.fullName().trim());
        user.setEmail(email);
        user.setPhone(blankToNull(request.phone()));
        user.setPasswordHash(passwordEncoder.encode(request.password()));
        user.setRole(request.role());
        user.setEnabled(true);
        user.setEmailVerified(false);
        try {
            // flush now so a concurrent duplicate fails here (unique email) and maps to 409
            user = userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account with this email already exists");
        }
        sendVerification(user);
        return issueTokens(user, UUID.randomUUID(), ip, userAgent).response();
    }

    /** FR-AUTH-4: the same message for unknown email, wrong password and disabled account. */
    @Transactional
    public AuthResponse login(LoginRequest request, String ip, String userAgent) {
        String email = normalizeEmail(request.email());
        User user = userRepository.findByEmail(email).orElse(null);
        boolean passwordMatches = passwordEncoder.matches(request.password(),
                user == null ? dummyHash : user.getPasswordHash());
        if (user == null || !passwordMatches || !user.isEnabled()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, INVALID_LOGIN);
        }
        user.setLastLoginAt(Instant.now());
        return issueTokens(user, UUID.randomUUID(), ip, userAgent).response();
    }

    /**
     * FR-AUTH-5: rotate. The presented token is revoked and replaced by a new one in the same
     * family. Presenting an already revoked token means it was copied, so the whole family is
     * revoked and the caller must log in again.
     */
    @Transactional(noRollbackFor = ResponseStatusException.class)
    public AuthResponse refresh(String rawRefreshToken, String ip, String userAgent) {
        RefreshToken current = refreshTokenRepository.findByTokenHashForUpdate(jwtService.sha256Hex(rawRefreshToken))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, INVALID_REFRESH));
        Instant now = Instant.now();
        if (current.getRevokedAt() != null) {
            int revoked = refreshTokenRepository.revokeFamily(current.getFamilyId(), now);
            log.warn("Refresh token reuse for user {}: revoked {} token(s) in family {}",
                    current.getUser().getId(), revoked, current.getFamilyId());
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, INVALID_REFRESH);
        }
        if (!current.getExpiresAt().isAfter(now)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, INVALID_REFRESH);
        }
        User user = current.getUser();
        if (!user.isEnabled()) {
            refreshTokenRepository.revokeAllForUser(user.getId(), now);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, INVALID_REFRESH);
        }
        current.setRevokedAt(now);
        Issued next = issueTokens(user, current.getFamilyId(), ip, userAgent);
        current.setReplacedBy(next.refreshTokenId());
        return next.response();
    }

    /** FR-AUTH-8: log out this login (the token's family). Unknown or revoked tokens are ignored. */
    @Transactional
    public void logout(String rawRefreshToken) {
        refreshTokenRepository.findByTokenHashForUpdate(jwtService.sha256Hex(rawRefreshToken))
                .ifPresent(t -> refreshTokenRepository.revokeFamily(t.getFamilyId(), Instant.now()));
    }

    /** FR-AUTH-3: mark the account verified from an unused, unexpired emailed token. */
    @Transactional
    public UserResponse verifyEmail(String rawToken) {
        EmailVerificationToken token = verificationTokenRepository.findByTokenHash(jwtService.sha256Hex(rawToken))
                .filter(OneTimeToken::isUsable)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired verification link"));
        token.setUsedAt(Instant.now());
        User user = token.getUser();
        user.setEmailVerified(true);
        return UserResponse.from(user);
    }

    /** Sends a fresh verification link to the signed-in user (no-op if already verified). */
    @Transactional
    public void resendVerification(UUID userId) {
        User user = findUser(userId);
        if (!user.isEmailVerified()) {
            sendVerification(user);
        }
    }

    /**
     * FR-AUTH-6: always the same reply, whether or not the account exists (no enumeration).
     * Earlier unused links stop working; the new one lasts {@code app.auth.reset-token-ttl}.
     */
    @Transactional
    public void forgotPassword(String email) {
        userRepository.findByEmail(normalizeEmail(email))
                .filter(User::isEnabled)
                .ifPresent(user -> {
                    resetTokenRepository.invalidateAllForUser(user.getId(), Instant.now());
                    String raw = newOneTimeToken(new PasswordResetToken(), user, resetTtl);
                    notifications.sendLink(NotificationClient.Type.PASSWORD_RESET, user.getId(),
                            appBaseUrl + "/reset-password?token=" + raw);
                });
    }

    /** FR-AUTH-7: set a new password from a valid reset token, then end every session. */
    @Transactional
    public void resetPassword(String rawToken, String newPassword) {
        PasswordResetToken token = resetTokenRepository.findByTokenHash(jwtService.sha256Hex(rawToken))
                .filter(OneTimeToken::isUsable)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired reset link"));
        User user = token.getUser();
        if (!user.isEnabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired reset link");
        }
        Instant now = Instant.now();
        token.setUsedAt(now);
        resetTokenRepository.invalidateAllForUser(user.getId(), now);
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        // The link proved control of the mailbox.
        user.setEmailVerified(true);
        refreshTokenRepository.revokeAllForUser(user.getId(), now);
    }

    /**
     * FR-AUTH-8: change the password of the signed-in user. Every other session is revoked;
     * the caller gets a fresh token pair so this session continues.
     */
    @Transactional
    public AuthResponse changePassword(UUID userId, String currentPassword, String newPassword, String ip, String userAgent) {
        User user = findUser(userId);
        if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Current password is incorrect");
        }
        if (passwordEncoder.matches(newPassword, user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The new password must be different from the current one");
        }
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        refreshTokenRepository.revokeAllForUser(user.getId(), Instant.now());
        return issueTokens(user, UUID.randomUUID(), ip, userAgent).response();
    }

    @Transactional(readOnly = true)
    public UserResponse me(UUID userId) {
        return UserResponse.from(findUser(userId));
    }

    private User findUser(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
    }

    /**
     * Admin-created account without a password (FR-AUTH-10): email a set-password link. It uses a
     * reset token with the longer {@code app.auth.invite-token-ttl}, redeemed by /reset-password.
     */
    public void sendAccountInvite(User user) {
        resetTokenRepository.invalidateAllForUser(user.getId(), Instant.now());
        String raw = newOneTimeToken(new PasswordResetToken(), user, inviteTtl);
        notifications.sendLink(NotificationClient.Type.ACCOUNT_CREATED, user.getId(),
                appBaseUrl + "/reset-password?token=" + raw);
    }

    private void sendVerification(User user) {
        verificationTokenRepository.invalidateAllForUser(user.getId(), Instant.now());
        String raw = newOneTimeToken(new EmailVerificationToken(), user, verificationTtl);
        notifications.sendLink(NotificationClient.Type.EMAIL_VERIFICATION, user.getId(),
                appBaseUrl + "/verify-email?token=" + raw);
    }

    /** Saves a hashed single-use token and returns the raw value (only ever sent in the link). */
    private <T extends OneTimeToken> String newOneTimeToken(T token, User user, Duration ttl) {
        String raw = jwtService.newOpaqueToken();
        token.setUser(user);
        token.setTokenHash(jwtService.sha256Hex(raw));
        token.setExpiresAt(Instant.now().plus(ttl));
        if (token instanceof PasswordResetToken t) {
            resetTokenRepository.save(t);
        } else if (token instanceof EmailVerificationToken t) {
            verificationTokenRepository.save(t);
        }
        return raw;
    }

    /** A token pair plus the stored refresh token's id (internal: recorded as {@code replacedBy}). */
    private record Issued(AuthResponse response, UUID refreshTokenId) {
    }

    private Issued issueTokens(User user, UUID familyId, String ip, String userAgent) {
        String rawRefreshToken = jwtService.newOpaqueToken();
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setTokenHash(jwtService.sha256Hex(rawRefreshToken));
        refreshToken.setFamilyId(familyId);
        refreshToken.setExpiresAt(Instant.now().plus(refreshTtl));
        refreshToken.setIpAddress(trimToLength(ip, 45));
        refreshToken.setUserAgent(trimToLength(userAgent, 255));
        refreshToken = refreshTokenRepository.save(refreshToken);

        return new Issued(new AuthResponse(jwtService.issueAccessToken(user), jwtService.accessExpiresInSeconds(),
                rawRefreshToken, refreshTtl.toSeconds(), UserResponse.from(user)), refreshToken.getId());
    }

    static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static String trimToLength(String value, int max) {
        if (value == null || value.isBlank()) return null;
        return value.length() <= max ? value : value.substring(0, max);
    }
}
