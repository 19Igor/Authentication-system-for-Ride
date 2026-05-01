package com.alibou.keycloak;

import com.alibou.keycloak.audit.AuditAction;
import com.alibou.keycloak.audit.AuditLogEntity;
import com.alibou.keycloak.audit.AuditLogRepository;
import com.alibou.keycloak.audit.AuditService;
import com.alibou.keycloak.audit.AuditServiceImpl;
import com.alibou.keycloak.security.CurrentUserService;
import com.alibou.keycloak.security.JwtRoleConverter;
import com.alibou.keycloak.security.UnauthorizedException;
import com.alibou.keycloak.user.UserEntity;
import com.alibou.keycloak.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = {KeycloakApplication.class, TestExceptionController.class})
@AutoConfigureMockMvc
class KeycloakApplicationTests {
	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private CurrentUserService currentUserService;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private AuditService auditService;

	@Autowired
	private AuditLogRepository auditLogRepository;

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

	@Test
	void currentUserServiceCreatesUserFromJwt() {
		String keycloakId = "test-create-" + UUID.randomUUID();
		setCurrentAuthentication(keycloakId, "student@example.com", "student1", "Student One", "ROLE_USER");

		try {
			UserEntity user = currentUserService.getOrCreateCurrentUser();

			assertThat(user.getId()).isNotNull();
			assertThat(user.getKeycloakId()).isEqualTo(keycloakId);
			assertThat(user.getEmail()).isEqualTo("student@example.com");
			assertThat(user.getUsername()).isEqualTo("student1");
			assertThat(user.getDisplayName()).isEqualTo("Student One");
			assertThat(user.getLastLoginAt()).isNotNull();
			assertThat(userRepository.findByKeycloakId(keycloakId)).isPresent();
		} finally {
			userRepository.findByKeycloakId(keycloakId).ifPresent(userRepository::delete);
			SecurityContextHolder.clearContext();
		}
	}

	@Test
	void currentUserServiceUpdatesExistingUser() {
		String keycloakId = "test-update-" + UUID.randomUUID();
		setCurrentAuthentication(keycloakId, "first@example.com", "first", "First User", "ROLE_USER");

		try {
			UserEntity created = currentUserService.getOrCreateCurrentUser();

			setCurrentAuthentication(keycloakId, "second@example.com", "second", "Second User", "ROLE_USER");
			UserEntity updated = currentUserService.getOrCreateCurrentUser();

			assertThat(updated.getId()).isEqualTo(created.getId());
			assertThat(updated.getEmail()).isEqualTo("second@example.com");
			assertThat(updated.getUsername()).isEqualTo("second");
			assertThat(updated.getDisplayName()).isEqualTo("Second User");
			assertThat(updated.getLastLoginAt()).isNotNull();
		} finally {
			userRepository.findByKeycloakId(keycloakId).ifPresent(userRepository::delete);
			SecurityContextHolder.clearContext();
		}
	}

	@Test
	void currentUserServiceReturnsCurrentRoles() {
		setCurrentAuthentication("test-roles", "roles@example.com", "roles", "Roles User", "ROLE_USER", "ROLE_ADMIN");

		try {
			Set<String> roles = currentUserService.getCurrentUserRoles();

			assertThat(roles).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
		} finally {
			SecurityContextHolder.clearContext();
		}
	}

	@Test
	void currentUserServiceRejectsMissingJwt() {
		SecurityContextHolder.clearContext();

		assertThatThrownBy(() -> currentUserService.getOrCreateCurrentUser())
				.isInstanceOf(UnauthorizedException.class);
	}

	@Test
	void globalExceptionHandlerReturnsApiError() throws Exception {
		mockMvc.perform(get("/api/public/test-errors/forbidden"))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.timestamp").exists())
				.andExpect(jsonPath("$.status").value(403))
				.andExpect(jsonPath("$.error").value("FORBIDDEN"))
				.andExpect(jsonPath("$.message").value("Forbidden"))
				.andExpect(jsonPath("$.path").value("/api/public/test-errors/forbidden"));
	}

	@Test
	void globalExceptionHandlerMapsExpectedStatuses() throws Exception {
		mockMvc.perform(get("/api/public/test-errors/bad-request"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.status").value(400));

		mockMvc.perform(get("/api/public/test-errors/not-found"))
				.andExpect(status().isNotFound())
				.andExpect(jsonPath("$.status").value(404));

		mockMvc.perform(get("/api/public/test-errors/conflict"))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.status").value(409));

		mockMvc.perform(get("/api/public/test-errors/unexpected"))
				.andExpect(status().isInternalServerError())
				.andExpect(jsonPath("$.status").value(500));
	}

	@Test
	void auditServiceWritesAuditLog() {
		UserEntity testUser = createTestUser("audit-write");
		UUID userId = testUser.getId();

		auditService.log(AuditAction.PROFILE_REQUESTED, userId, null, "profile requested");

		List<AuditLogEntity> logs = auditLogRepository.findAll();
		AuditLogEntity auditLog = logs.stream()
				.filter(log -> userId.equals(log.getUserId()))
				.findFirst()
				.orElseThrow();

		try {
			assertThat(auditLog.getAction()).isEqualTo(AuditAction.PROFILE_REQUESTED);
			assertThat(auditLog.getProjectId()).isNull();
			assertThat(auditLog.getDetails()).isEqualTo("profile requested");
			assertThat(auditLog.getCreatedAt()).isNotNull();
		} finally {
			auditLogRepository.delete(auditLog);
			userRepository.delete(testUser);
		}
	}

	@Test
	void auditServiceReadsRequestIpAndUserAgent() throws Exception {
		UserEntity testUser = createTestUser("audit-request");
		UUID userId = testUser.getId();
		MvcResult result = mockMvc.perform(get("/api/public/ping")
						.header("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
						.header("User-Agent", "Audit Test"))
				.andExpect(status().isOk())
				.andReturn();

		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(result.getRequest()));
		try {
			auditService.log(AuditAction.PROJECT_OPENED, userId, null, "with request");
		} finally {
			RequestContextHolder.resetRequestAttributes();
		}

		AuditLogEntity auditLog = auditLogRepository.findAll().stream()
				.filter(log -> userId.equals(log.getUserId()))
				.findFirst()
				.orElseThrow();

		try {
			assertThat(auditLog.getIpAddress()).isEqualTo("203.0.113.10");
			assertThat(auditLog.getUserAgent()).isEqualTo("Audit Test");
		} finally {
			auditLogRepository.delete(auditLog);
			userRepository.delete(testUser);
		}
	}

	@Test
	void auditServiceDoesNotThrowWhenRepositoryFails() {
		AuditLogRepository repository = mock(AuditLogRepository.class);
		when(repository.save(org.mockito.ArgumentMatchers.any(AuditLogEntity.class)))
				.thenThrow(new RuntimeException("db is down"));

		AuditService failingAuditService = new AuditServiceImpl(repository);

		failingAuditService.log(AuditAction.ACCESS_DENIED, null, null, "ignored failure");
	}

	private static org.springframework.security.core.Authentication authenticationWithRoles(String... roles) {
		return authenticationWithJwt(jwt("test-user", "test@example.com", "test", "Test User", roles));
	}

	private UserEntity createTestUser(String prefix) {
		String value = prefix + "-" + UUID.randomUUID();
		UserEntity user = new UserEntity();
		user.setKeycloakId(value);
		user.setEmail(value + "@example.com");
		user.setUsername(value);
		user.setDisplayName(value);
		return userRepository.save(user);
	}

	private static void setCurrentAuthentication(
			String subject,
			String email,
			String username,
			String name,
			String... roles
	) {
		SecurityContextHolder.getContext().setAuthentication(
				authenticationWithJwt(jwt(subject, email, username, name, roles))
		);
	}

	private static Authentication authenticationWithJwt(Jwt jwt) {
		return new JwtRoleConverter().convert(jwt);
	}

	private static Jwt jwt(String subject, String email, String username, String name, String... roles) {
		return Jwt.withTokenValue("test-token")
				.header("alg", "none")
				.subject(subject)
				.claim("email", email)
				.claim("preferred_username", username)
				.claim("name", name)
				.claim("realm_access", roles(roles))
				.build();
	}

	private static Map<String, Object> roles(String... roles) {
		return Map.of("roles", List.of(roles));
	}
}
