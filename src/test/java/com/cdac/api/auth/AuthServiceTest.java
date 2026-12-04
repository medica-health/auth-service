package com.cdac.api.auth;

import com.cdac.api.auth.dto.AuthResponse;
import com.cdac.api.auth.dto.LoginRequest;
import com.cdac.api.auth.dto.RegisterRequest;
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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthServiceTest {

    private final UserRepository users = mock(UserRepository.class);
    private final RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
    private final PasswordResetTokenRepository resetTokens = mock(PasswordResetTokenRepository.class);
    private final EmailVerificationTokenRepository verificationTokens = mock(EmailVerificationTokenRepository.class);
    private final NotificationClient notifications = mock(NotificationClient.class);
    @SuppressWarnings("deprecation")
    private final PasswordEncoder encoder = NoOpPasswordEncoder.getInstance();
    private final JwtService jwt = new JwtService("test-secret-that-is-at-least-32-chars-long", "cdac-auth", "cdac-api",
            Duration.ofMinutes(15));
    private AuthService service;

    @BeforeEach
    void setUp() {
        service = new AuthService(users, refreshTokens, resetTokens, verificationTokens, encoder, jwt, notifications,
                Duration.ofDays(7), Duration.ofMinutes(30), Duration.ofHours(24), Duration.ofHours(72),
                "http://localhost:3000/");
        when(refreshTokens.save(any())).thenAnswer(inv -> {
            RefreshToken t = inv.getArgument(0);
            t.setId(UUID.randomUUID());
            return t;
        });
    }

    private User user(String password) {
        User u = new User();
        u.setId(UUID.randomUUID());
        u.setEmail("asha@example.com");
        u.setFullName("Asha");
        u.setRole(Role.PATIENT);
        u.setPasswordHash(password);
        u.setEnabled(true);
        return u;
    }

    private RefreshToken stored(User u, String raw, Instant revokedAt, Instant expiresAt) {
        RefreshToken t = new RefreshToken();
        t.setId(UUID.randomUUID());
        t.setUser(u);
        t.setTokenHash(jwt.sha256Hex(raw));
        t.setFamilyId(UUID.randomUUID());
        t.setRevokedAt(revokedAt);
        t.setExpiresAt(expiresAt);
        when(refreshTokens.findByTokenHashForUpdate(jwt.sha256Hex(raw))).thenReturn(Optional.of(t));
        return t;
    }

    @Test
    void registerSendsVerificationLinkAndMapsRaceToConflict() {
        RegisterRequest req = new RegisterRequest("Asha", " Asha@Example.com ", null, "secret123", Role.PATIENT);
        when(users.saveAndFlush(any())).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(UUID.randomUUID());
            return u;
        });
        AuthResponse res = service.register(req, "1.2.3.4", "test");
        assertThat(res.user().email()).isEqualTo("asha@example.com");
        verify(notifications).sendLink(eq(NotificationClient.Type.EMAIL_VERIFICATION), eq(res.user().id()),
                startsWith("http://localhost:3000/verify-email?token="));

        doThrow(new DataIntegrityViolationException("duplicate")).when(users).saveAndFlush(any());
        assertThatThrownBy(() -> service.register(req, null, null))
                .isInstanceOf(ResponseStatusException.class).hasMessageContaining("already exists");
    }

    @Test
    void registerRejectsStaffRoles() {
        RegisterRequest req = new RegisterRequest("Eve", "eve@example.com", null, "secret123", Role.ADMIN);
        assertThatThrownBy(() -> service.register(req, null, null)).hasMessageContaining("PATIENT and DOCTOR");
    }

    @Test
    void loginGivesOneMessageForEveryFailure() {
        User disabled = user("secret123");
        disabled.setEnabled(false);
        when(users.findByEmail("asha@example.com")).thenReturn(Optional.of(disabled));
        assertThatThrownBy(() -> service.login(new LoginRequest("asha@example.com", "secret123"), null, null))
                .hasMessageContaining(AuthService.INVALID_LOGIN);
        assertThatThrownBy(() -> service.login(new LoginRequest("nobody@example.com", "x"), null, null))
                .hasMessageContaining(AuthService.INVALID_LOGIN);
    }

    @Test
    void refreshRotatesWithinTheSameFamily() {
        User u = user("pw");
        RefreshToken old = stored(u, "raw-1", null, Instant.now().plusSeconds(600));

        AuthResponse res = service.refresh("raw-1", null, null);

        assertThat(res.refreshToken()).isNotEqualTo("raw-1");
        assertThat(old.getRevokedAt()).isNotNull();
        assertThat(old.getReplacedBy()).isNotNull();
        verify(refreshTokens).save(org.mockito.ArgumentMatchers.argThat(t -> t != old && t.getFamilyId().equals(old.getFamilyId())));
    }

    @Test
    void reusingARevokedTokenRevokesTheWholeFamily() {
        User u = user("pw");
        RefreshToken old = stored(u, "raw-1", Instant.now().minusSeconds(5), Instant.now().plusSeconds(600));

        assertThatThrownBy(() -> service.refresh("raw-1", null, null)).hasMessageContaining(AuthService.INVALID_REFRESH);
        verify(refreshTokens).revokeFamily(eq(old.getFamilyId()), any());
        verify(refreshTokens, never()).save(any());
    }

    @Test
    void expiredOrUnknownRefreshTokenIsRejected() {
        stored(user("pw"), "raw-old", null, Instant.now().minusSeconds(1));
        assertThatThrownBy(() -> service.refresh("raw-old", null, null)).hasMessageContaining(AuthService.INVALID_REFRESH);
        assertThatThrownBy(() -> service.refresh("unknown", null, null)).hasMessageContaining(AuthService.INVALID_REFRESH);
    }

    @Test
    void forgotPasswordOnlyMailsExistingEnabledAccounts() {
        when(users.findByEmail(anyString())).thenReturn(Optional.empty());
        service.forgotPassword("nobody@example.com");
        verify(notifications, never()).sendLink(any(), any(), anyString());

        User u = user("pw");
        when(users.findByEmail("asha@example.com")).thenReturn(Optional.of(u));
        service.forgotPassword("ASHA@example.com");
        verify(resetTokens).invalidateAllForUser(eq(u.getId()), any());
        verify(notifications).sendLink(eq(NotificationClient.Type.PASSWORD_RESET), eq(u.getId()),
                startsWith("http://localhost:3000/reset-password?token="));
    }

    @Test
    void resetPasswordUsesTheTokenOnceAndEndsSessions() {
        User u = user("old-password1");
        PasswordResetToken token = new PasswordResetToken();
        token.setUser(u);
        token.setExpiresAt(Instant.now().plusSeconds(600));
        when(resetTokens.findByTokenHash(jwt.sha256Hex("reset-raw"))).thenReturn(Optional.of(token));

        service.resetPassword("reset-raw", "new-password1");

        assertThat(u.getPasswordHash()).isEqualTo("new-password1");
        assertThat(token.getUsedAt()).isNotNull();
        verify(refreshTokens).revokeAllForUser(eq(u.getId()), any());
        // now used: a second attempt fails
        assertThatThrownBy(() -> service.resetPassword("reset-raw", "another-pass1")).hasMessageContaining("Invalid or expired");
    }

    @Test
    void changePasswordChecksTheCurrentOneAndRevokesOtherSessions() {
        User u = user("current-pass1");
        when(users.findById(u.getId())).thenReturn(Optional.of(u));

        assertThatThrownBy(() -> service.changePassword(u.getId(), "wrong", "new-pass1", null, null))
                .hasMessageContaining("Current password is incorrect");
        assertThatThrownBy(() -> service.changePassword(u.getId(), "current-pass1", "current-pass1", null, null))
                .hasMessageContaining("must be different");

        AuthResponse res = service.changePassword(u.getId(), "current-pass1", "new-pass1", null, null);
        assertThat(u.getPasswordHash()).isEqualTo("new-pass1");
        assertThat(res.accessToken()).isNotBlank();
        verify(refreshTokens).revokeAllForUser(eq(u.getId()), any());
    }
}
