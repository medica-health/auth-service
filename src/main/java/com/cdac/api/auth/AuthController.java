package com.cdac.api.auth;

import com.cdac.api.auth.dto.AuthResponse;
import com.cdac.api.auth.dto.LoginRequest;
import com.cdac.api.auth.dto.RegisterRequest;
import com.cdac.api.auth.dto.TokenRequests.ChangePasswordRequest;
import com.cdac.api.auth.dto.TokenRequests.ForgotPasswordRequest;
import com.cdac.api.auth.dto.TokenRequests.RefreshRequest;
import com.cdac.api.auth.dto.TokenRequests.ResetPasswordRequest;
import com.cdac.api.auth.dto.TokenRequests.VerifyEmailRequest;
import com.cdac.api.auth.dto.UserResponse;
import com.cdac.api.dto.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * Account and token endpoints (design 9.3). Public: register, login, refresh, logout,
 * verify-email, forgot-password and reset-password (SecurityConfig and the gateway agree on this
 * list). Signed in: me, change-password, resend-verification. Login attempts are rate-limited by
 * the gateway (FR-AUTH-11).
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    static final String RESET_SENT = "If the account exists, a reset link has been sent";

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    /** FR-AUTH-1, 2, 3 → 201 with tokens; 409 for a taken email. */
    @PostMapping("/register")
    public ResponseEntity<ApiResponse<AuthResponse>> register(@Valid @RequestBody RegisterRequest request,
                                                              HttpServletRequest http) {
        AuthResponse response = authService.register(request, clientIp(http), http.getHeader("User-Agent"));
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("Account registered successfully", response));
    }

    /** FR-AUTH-4 → tokens, or 401 "Invalid email or password". */
    @PostMapping("/login")
    public ResponseEntity<ApiResponse<AuthResponse>> login(@Valid @RequestBody LoginRequest request,
                                                           HttpServletRequest http) {
        AuthResponse response = authService.login(request, clientIp(http), http.getHeader("User-Agent"));
        return ResponseEntity.ok(ApiResponse.ok("Login successful", response));
    }

    /** FR-AUTH-5 → a new token pair; the presented refresh token stops working. */
    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<AuthResponse>> refresh(@Valid @RequestBody RefreshRequest request,
                                                             HttpServletRequest http) {
        AuthResponse response = authService.refresh(request.refreshToken(), clientIp(http), http.getHeader("User-Agent"));
        return ResponseEntity.ok(ApiResponse.ok("Token refreshed", response));
    }

    /** FR-AUTH-8 → always 200, so a client can always clear its session. */
    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Void>> logout(@Valid @RequestBody RefreshRequest request) {
        authService.logout(request.refreshToken());
        return ResponseEntity.ok(ApiResponse.ok("Logged out", null));
    }

    /** FR-AUTH-3 → the verified user, or 400 for an invalid or expired link. */
    @PostMapping("/verify-email")
    public ResponseEntity<ApiResponse<UserResponse>> verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        return ResponseEntity.ok(ApiResponse.ok("Email verified", authService.verifyEmail(request.token())));
    }

    /** Sends a new verification link to the signed-in user. */
    @PostMapping("/resend-verification")
    public ResponseEntity<ApiResponse<Void>> resendVerification(@AuthenticationPrincipal Jwt jwt) {
        authService.resendVerification(UUID.fromString(jwt.getSubject()));
        return ResponseEntity.ok(ApiResponse.ok("If your email isn't verified yet, a new link has been sent", null));
    }

    /** FR-AUTH-6 → always the same 200 reply (no account enumeration). */
    @PostMapping("/forgot-password")
    public ResponseEntity<ApiResponse<Void>> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        authService.forgotPassword(request.email());
        return ResponseEntity.ok(ApiResponse.ok(RESET_SENT, null));
    }

    /** FR-AUTH-7 → 200, or 400 for an invalid, used or expired token. Every session is ended. */
    @PostMapping("/reset-password")
    public ResponseEntity<ApiResponse<Void>> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        authService.resetPassword(request.token(), request.newPassword());
        return ResponseEntity.ok(ApiResponse.ok("Password has been reset. Please log in.", null));
    }

    /** FR-AUTH-8 → a fresh token pair; other sessions are revoked. */
    @PostMapping("/change-password")
    public ResponseEntity<ApiResponse<AuthResponse>> changePassword(@AuthenticationPrincipal Jwt jwt,
                                                                    @Valid @RequestBody ChangePasswordRequest request,
                                                                    HttpServletRequest http) {
        AuthResponse response = authService.changePassword(UUID.fromString(jwt.getSubject()),
                request.currentPassword(), request.newPassword(), clientIp(http), http.getHeader("User-Agent"));
        return ResponseEntity.ok(ApiResponse.ok("Password changed", response));
    }

    @GetMapping("/me")
    public ResponseEntity<ApiResponse<UserResponse>> me(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(ApiResponse.ok("Current user", authService.me(UUID.fromString(jwt.getSubject()))));
    }

    private String clientIp(HttpServletRequest request) {
        // Do not trust X-Forwarded-For unless a trusted reverse proxy is configured.
        return request.getRemoteAddr();
    }
}
