package com.cdac.api.admin;

import com.cdac.api.admin.AdminUserRequests.CreateUserRequest;
import com.cdac.api.admin.AdminUserRequests.UpdateUserRequest;
import com.cdac.api.auth.AuthService;
import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import com.cdac.api.repository.RefreshTokenRepository;
import com.cdac.api.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AdminUserServiceTest {

    private final UserRepository users = mock(UserRepository.class);
    private final RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
    private final AuthService authService = mock(AuthService.class);
    @SuppressWarnings("deprecation")
    private final AdminUserService service = new AdminUserService(users, refreshTokens,
            NoOpPasswordEncoder.getInstance(), authService);

    private User existing(Role role) {
        User u = new User();
        u.setId(UUID.randomUUID());
        u.setEmail(role.name().toLowerCase() + "@example.com");
        u.setFullName("Someone");
        u.setRole(role);
        u.setEnabled(true);
        when(users.findById(u.getId())).thenReturn(Optional.of(u));
        return u;
    }

    @Test
    void disablingAUserRevokesTheirSessions() {
        User doctor = existing(Role.DOCTOR);
        service.update(doctor.getId(), new UpdateUserRequest(null, false, null, null), UUID.randomUUID());
        assertThat(doctor.isEnabled()).isFalse();
        verify(refreshTokens).revokeAllForUser(eq(doctor.getId()), any());
    }

    @Test
    void renamingDoesNotRevokeSessions() {
        User doctor = existing(Role.DOCTOR);
        service.update(doctor.getId(), new UpdateUserRequest(null, null, "Dr New", null), UUID.randomUUID());
        assertThat(doctor.getFullName()).isEqualTo("Dr New");
        verify(refreshTokens, never()).revokeAllForUser(any(), any());
    }

    @Test
    void anAdminCannotDemoteThemselves() {
        User admin = existing(Role.ADMIN);
        assertThatThrownBy(() -> service.update(admin.getId(), new UpdateUserRequest(Role.PATIENT, null, null, null), admin.getId()))
                .hasMessageContaining("your own account");
    }

    @Test
    void theLastEnabledAdminCannotBeDisabled() {
        User admin = existing(Role.ADMIN);
        when(users.countByRoleAndEnabledTrue(Role.ADMIN)).thenReturn(1L);
        assertThatThrownBy(() -> service.update(admin.getId(), new UpdateUserRequest(null, false, null, null), UUID.randomUUID()))
                .hasMessageContaining("last enabled admin");

        when(users.countByRoleAndEnabledTrue(Role.ADMIN)).thenReturn(2L);
        service.update(admin.getId(), new UpdateUserRequest(null, false, null, null), UUID.randomUUID());
        assertThat(admin.isEnabled()).isFalse();
    }

    @Test
    void createWithoutPasswordSendsAnInvite() {
        when(users.saveAndFlush(any())).thenAnswer(inv -> inv.getArgument(0));
        var res = service.create(new CreateUserRequest("Rita", "Rita@Example.com", null, Role.RECEPTIONIST, null));
        assertThat(res.email()).isEqualTo("rita@example.com");
        assertThat(res.emailVerified()).isTrue();
        verify(authService).sendAccountInvite(any());
        // NoOp encoder stores the generated password as-is: BCrypt accepts at most 72 bytes
        verify(users).saveAndFlush(org.mockito.ArgumentMatchers.argThat(u -> u.getPasswordHash().length() <= 72));

        service.create(new CreateUserRequest("Raj", "raj@example.com", null, Role.ADMIN, "strong-pass1"));
        verify(authService).sendAccountInvite(any()); // still only the first one
    }
}
