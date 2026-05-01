package com.alibou.keycloak;

import com.alibou.keycloak.security.JwtRoleConverter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.Map;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class KeycloakApplicationTests {
	@Autowired
	private MockMvc mockMvc;

	@Test
	void contextLoads() {
	}

	@Test
	void publicEndpointIsAvailableWithoutToken() throws Exception {
		mockMvc.perform(get("/api/public/ping"))
				.andExpect(status().isOk());
	}

	@Test
	void protectedEndpointRequiresToken() throws Exception {
		mockMvc.perform(get("/api/v1/demo"))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void protectedEndpointAcceptsValidJwt() throws Exception {
		mockMvc.perform(get("/api/v1/demo")
						.with(authentication(authenticationWithRoles("ROLE_USER"))))
				.andExpect(status().isOk());
	}

	@Test
	void adminEndpointRequiresAdminRole() throws Exception {
		mockMvc.perform(get("/api/admin/ping")
						.with(authentication(authenticationWithRoles("ROLE_USER"))))
				.andExpect(status().isForbidden());
	}

	@Test
	void adminEndpointAcceptsAdminRoleWithOrWithoutPrefix() throws Exception {
		mockMvc.perform(get("/api/admin/ping")
						.with(authentication(authenticationWithRoles("ADMIN"))))
				.andExpect(status().isOk());
	}

	private static org.springframework.security.core.Authentication authenticationWithRoles(String... roles) {
		Jwt jwt = Jwt.withTokenValue("test-token")
				.header("alg", "none")
				.subject("test-user")
				.claim("realm_access", roles(roles))
				.build();

		return new JwtRoleConverter().convert(jwt);
	}

	private static Map<String, Object> roles(String... roles) {
		return Map.of("roles", List.of(roles));
	}
}
