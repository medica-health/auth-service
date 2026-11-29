package com.cdac.api.auth;

import com.cdac.api.auth.dto.AuthResponse;
import com.cdac.api.auth.dto.LoginRequest;
import com.cdac.api.auth.dto.RegisterRequest;
import com.cdac.api.auth.dto.UserResponse;
import com.cdac.api.model.RefreshToken;
import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import com.cdac.api.repository.RefreshTokenRepository;
import com.cdac.api.repository.UserRepository;
import com.cdac.api.security.JwtService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

@Service
public class AuthService {
    private static final String DUMMY_BCRYPT_HASH = "$2a$12$C6UzMDM.H6dfI/f/IKcEe.4o7t3lJjM9qQ9f6vYJ8k8u2QyK7w5yK";

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final Duration refreshTtl;

    public AuthService(UserRepository userRepository,
                       RefreshTokenRepository refreshTokenRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       @Value("${app.jwt.refresh-token-ttl:7d}") Duration refreshTtl) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTtl = refreshTtl;
    }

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
        user.setPhone(request.phone() == null || request.phone().isBlank() ? null : request.phone().trim());
        user.setPasswordHash(passwordEncoder.encode(request.password()));
        user.setRole(request.role());
        user.setEnabled(true);
        user.setEmailVerified(false);
        user = userRepository.save(user);
        return issueTokens(user, ip, userAgent);
    }

    @Transactional
    public AuthResponse login(LoginRequest request, String ip, String userAgent) {
        String email = normalizeEmail(request.email());
        User user = userRepository.findByEmail(email).orElse(null);
        boolean passwordMatches = passwordEncoder.matches(request.password(),
                user == null ? DUMMY_BCRYPT_HASH : user.getPasswordHash());
        if (user == null || !passwordMatches || !user.isEnabled()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid email or password");
        }
        user.setLastLoginAt(Instant.now());
        userRepository.save(user);
        return issueTokens(user, ip, userAgent);
    }

    @Transactional(readOnly = true)
    public UserResponse me(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
        return UserResponse.from(user);
    }

    private AuthResponse issueTokens(User user, String ip, String userAgent) {
        String rawRefreshToken = jwtService.newOpaqueToken();
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setTokenHash(jwtService.sha256Hex(rawRefreshToken));
        refreshToken.setFamilyId(UUID.randomUUID());
        refreshToken.setExpiresAt(Instant.now().plus(refreshTtl));
        refreshToken.setIpAddress(trimToLength(ip, 45));
        refreshToken.setUserAgent(trimToLength(userAgent, 255));
        refreshTokenRepository.save(refreshToken);

        return new AuthResponse(jwtService.issueAccessToken(user), jwtService.accessExpiresInSeconds(),
                rawRefreshToken, refreshTtl.toSeconds(), UserResponse.from(user));
    }

    private static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private static String trimToLength(String value, int max) {
        if (value == null || value.isBlank()) return null;
        return value.length() <= max ? value : value.substring(0, max);
    }
}
