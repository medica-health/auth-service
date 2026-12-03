package com.cdac.api.internal;

import com.cdac.api.model.Role;
import com.cdac.api.model.User;
import com.cdac.api.repository.UserRepository;
import com.cdac.api.security.SecurityConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The internal user directory the other services call instead of reading the auth schema. */
@WebMvcTest(value = InternalUserController.class, properties = "app.internal.api-key=k")
@Import(SecurityConfig.class)
class InternalUserControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    @MockitoBean
    private UserRepository users;

    private static User user(UUID id) {
        User u = new User();
        u.setId(id);
        u.setEmail("asha@example.com");
        u.setFullName("Asha Rao");
        u.setPasswordHash("$2a$12$secret");
        u.setRole(Role.PATIENT);
        return u;
    }

    @Test
    void requiresTheApiKey() throws Exception {
        mockMvc.perform(get("/api/internal/users/" + UUID.randomUUID()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void returnsTheSummaryWithoutThePasswordHash() throws Exception {
        UUID id = UUID.randomUUID();
        when(users.findById(id)).thenReturn(Optional.of(user(id)));

        mockMvc.perform(get("/api/internal/users/" + id).header("X-Api-Key", "k"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.fullName").value("Asha Rao"))
                .andExpect(jsonPath("$.data.role").value("PATIENT"))
                .andExpect(jsonPath("$.data.passwordHash").doesNotExist());
    }

    @Test
    void unknownUserIs404() throws Exception {
        when(users.findById(any())).thenReturn(Optional.empty());
        mockMvc.perform(get("/api/internal/users/" + UUID.randomUUID()).header("X-Api-Key", "k"))
                .andExpect(status().isNotFound());
    }

    @Test
    void emailLookupIsCaseInsensitive() throws Exception {
        UUID id = UUID.randomUUID();
        when(users.findByEmail("asha@example.com")).thenReturn(Optional.of(user(id)));
        mockMvc.perform(get("/api/internal/users/by-email").param("email", " Asha@Example.COM ").header("X-Api-Key", "k"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.id").value(id.toString()));
    }

    @Test
    void batch() throws Exception {
        UUID id = UUID.randomUUID();
        when(users.findAllById(List.of(id))).thenReturn(List.of(user(id)));
        mockMvc.perform(post("/api/internal/users/batch").header("X-Api-Key", "k")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"ids\":[\"" + id + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].email").value("asha@example.com"));
    }
}
