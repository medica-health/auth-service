package com.cdac.api.controller;

import com.cdac.api.security.SecurityConfig;
import com.cdac.api.service.DatabaseStatusService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Map;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(HealthController.class)
@Import(SecurityConfig.class) // use the app's filter chain, not Boot's default (which would 401)
class HealthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    /** SecurityConfig's resource server needs a decoder; the real one lives in JwtService, outside this slice. */
    @MockitoBean
    private JwtDecoder jwtDecoder;

    @MockitoBean
    private DatabaseStatusService databaseStatusService;

    @Test
    void healthReportsDatabase() throws Exception {
        when(databaseStatusService.status()).thenReturn(Map.of("postgres", "up"));

        mockMvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.environment").exists())
                .andExpect(jsonPath("$.data.databases.postgres").value("up"))
                .andExpect(jsonPath("$.data.databases.mongodb").doesNotExist());
    }

    @Test
    void unlistedRouteWithoutTokenReturns401Envelope() throws Exception {
        // SecurityConfig requires a token for anything not explicitly public, so an anonymous
        // request is refused before routing (it can't learn which routes exist).
        mockMvc.perform(get("/api/does-not-exist"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.message").value("Authentication required"));
    }
}
