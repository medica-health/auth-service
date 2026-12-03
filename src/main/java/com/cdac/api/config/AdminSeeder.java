package com.cdac.api.config;

import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import com.cdac.api.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;

/**
 * FR-AUTH-9: creates the first ADMIN from {@code ADMIN_EMAIL} / {@code ADMIN_PASSWORD} at startup
 * (after Flyway). Idempotent: does nothing if either is blank or any ADMIN already exists, and
 * never overwrites an existing password. The password is never logged.
 */
@Component
public class AdminSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminSeeder.class);

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final String email;
    private final String password;

    public AdminSeeder(UserRepository users, PasswordEncoder passwordEncoder,
                       @Value("${app.seed-admin.email:}") String email,
                       @Value("${app.seed-admin.password:}") String password) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.email = email;
        this.password = password;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (email == null || email.isBlank() || password == null || password.isBlank()) {
            return;
        }
        if (users.existsByRole(Role.ADMIN)) {
            return;
        }
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        if (users.existsByEmail(normalized)) {
            log.warn("ADMIN_EMAIL {} belongs to an existing non-admin account; not seeding an admin", normalized);
            return;
        }
        if (password.length() < 8) {
            log.warn("ADMIN_PASSWORD is shorter than 8 characters; not seeding an admin");
            return;
        }
        User admin = new User();
        admin.setEmail(normalized);
        admin.setFullName("Platform Admin");
        admin.setPasswordHash(passwordEncoder.encode(password));
        admin.setRole(Role.ADMIN);
        admin.setEnabled(true);
        admin.setEmailVerified(true);
        users.save(admin);
        log.info("Seeded initial admin {}", normalized);
    }
}
