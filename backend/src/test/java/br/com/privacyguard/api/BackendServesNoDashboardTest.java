package br.com.privacyguard.api;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

/** The dashboard is the frontend image's job: the backend exposes the API and nothing is public outside it. */
@SpringBootTest
@AutoConfigureMockMvc
class BackendServesNoDashboardTest {
    @Autowired MockMvc mvc;

    @Test
    void dashboardPathsAreNotPublicOnTheBackend() throws Exception {
        mvc.perform(get("/")).andExpect(status().isUnauthorized());
        mvc.perform(get("/index.html")).andExpect(status().isUnauthorized());
        mvc.perform(get("/assets/index.js")).andExpect(status().isUnauthorized());
    }

    @Test
    void apiRequiresAnOperatorSessionAndCarriesTheSecurityHeaders() throws Exception {
        mvc.perform(get("/api/system/status"))
            .andExpect(status().isUnauthorized())
            .andExpect(header().string("Content-Security-Policy", containsString("default-src 'self'")))
            .andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")))
            .andExpect(header().string("Referrer-Policy", "no-referrer"))
            .andExpect(header().string("X-Frame-Options", "DENY"))
            .andExpect(header().string("Permissions-Policy", containsString("camera=()")));
        mvc.perform(get("/api/incidents")).andExpect(status().isUnauthorized());
    }
}
