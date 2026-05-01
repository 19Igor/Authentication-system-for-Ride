package com.alibou.keycloak;

import com.alibou.keycloak.audit.AuditAction;
import com.alibou.keycloak.audit.AuditLogEntity;
import com.alibou.keycloak.audit.AuditLogRepository;
import com.alibou.keycloak.audit.AuditService;
import com.alibou.keycloak.audit.AuditServiceImpl;
import com.alibou.keycloak.common.ForbiddenException;
import com.alibou.keycloak.common.NotFoundException;
import com.alibou.keycloak.member.ProjectMemberEntity;
import com.alibou.keycloak.member.ProjectMemberRepository;
import com.alibou.keycloak.member.ProjectRole;
import com.alibou.keycloak.profile.DynamicProfileService;
import com.alibou.keycloak.profile.Permission;
import com.alibou.keycloak.profile.ProjectDynamicProfileResponse;
import com.alibou.keycloak.profile.UserProfileResponse;
import com.alibou.keycloak.project.ProjectEntity;
import com.alibou.keycloak.project.ProjectMode;
import com.alibou.keycloak.project.ProjectRepository;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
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

	@Autowired
	private DynamicProfileService dynamicProfileService;

	@Autowired
	private ProjectRepository projectRepository;

	@Autowired
	private ProjectMemberRepository projectMemberRepository;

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
	void profileEndpointsRequireToken() throws Exception {
		mockMvc.perform(get("/api/profile/me"))
				.andExpect(status().isUnauthorized());

		mockMvc.perform(get("/api/projects/{projectId}/profile", UUID.randomUUID()))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void protectedEndpointAcceptsValidJwt() throws Exception {
		mockMvc.perform(get("/api/v1/demo")
						.with(authentication(authenticationWithRoles("ROLE_USER"))))
				.andExpect(status().isOk());
	}

	@Test
	void corsPreflightAllowsWebIdeAuthorizationHeader() throws Exception {
		mockMvc.perform(options("/api/profile/me")
						.header("Origin", "http://localhost:5173")
						.header("Access-Control-Request-Method", "GET")
						.header("Access-Control-Request-Headers", "authorization"))
				.andExpect(status().isOk())
				.andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
						.string("Access-Control-Allow-Origin", "http://localhost:5173"))
				.andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
						.string("Access-Control-Allow-Headers", "authorization"));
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

	@Test
	void dynamicProfileServiceReturnsCurrentUserProfile() {
		String keycloakId = "profile-" + UUID.randomUUID();
		setCurrentAuthentication(keycloakId, "profile@example.com", "profile", "Profile User", "ROLE_USER", "ROLE_ADMIN");

		try {
			UserProfileResponse profile = dynamicProfileService.getCurrentUserProfile();

			assertThat(profile.user().keycloakId()).isEqualTo(keycloakId);
			assertThat(profile.globalRoles()).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
			assertThat(profile.permissions().canCreateProject()).isTrue();
			assertThat(profile.permissions().canViewAdminPanel()).isTrue();
			assertThat(auditLogRepository.findAll()).anyMatch(log ->
					AuditAction.PROFILE_REQUESTED.equals(log.getAction())
							&& profile.user().id().equals(log.getUserId())
			);
		} finally {
			cleanupCurrentUser(keycloakId);
			SecurityContextHolder.clearContext();
		}
	}

	@Test
	void dynamicProfileServiceBuildsActiveOwnerPermissions() {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);

		try {
			ProjectDynamicProfileResponse profile = dynamicProfileService.getProjectProfile(context.project.getId());

			assertThat(profile.projectRole()).isEqualTo(ProjectRole.OWNER);
			assertThat(profile.projectMode()).isEqualTo(ProjectMode.ACTIVE);
			assertThat(profile.permissions().canViewProject()).isTrue();
			assertThat(profile.permissions().canEditCode()).isTrue();
			assertThat(profile.permissions().canRunCode()).isTrue();
			assertThat(profile.permissions().canViewLogs()).isTrue();
			assertThat(profile.permissions().canManageMembers()).isTrue();
			assertThat(profile.permissions().canDeleteProject()).isTrue();
			assertThat(profile.permissions().canEditProjectSettings()).isTrue();
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void dynamicProfileServiceBuildsReadOnlyEditorPermissions() {
		TestProjectContext context = createProjectContext(ProjectRole.EDITOR, ProjectMode.READ_ONLY);

		try {
			ProjectDynamicProfileResponse profile = dynamicProfileService.getProjectProfile(context.project.getId());

			assertThat(profile.permissions().canViewProject()).isTrue();
			assertThat(profile.permissions().canEditCode()).isFalse();
			assertThat(profile.permissions().canRunCode()).isFalse();
			assertThat(profile.permissions().canViewLogs()).isTrue();
			assertThat(profile.permissions().canManageMembers()).isFalse();
			assertThat(profile.permissions().canDeleteProject()).isFalse();
			assertThat(profile.permissions().canEditProjectSettings()).isFalse();
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void dynamicProfileServiceBuildsArchivedOwnerPermissions() {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ARCHIVED);

		try {
			ProjectDynamicProfileResponse profile = dynamicProfileService.getProjectProfile(context.project.getId());

			assertThat(profile.permissions().canViewProject()).isTrue();
			assertThat(profile.permissions().canEditCode()).isFalse();
			assertThat(profile.permissions().canRunCode()).isFalse();
			assertThat(profile.permissions().canViewLogs()).isFalse();
			assertThat(profile.permissions().canManageMembers()).isFalse();
			assertThat(profile.permissions().canDeleteProject()).isFalse();
			assertThat(profile.permissions().canEditProjectSettings()).isFalse();
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void dynamicProfileServiceRejectsMissingProjectAndMembership() {
		TestProjectContext context = createProjectContext(ProjectRole.VIEWER, ProjectMode.ACTIVE);
		UUID projectId = context.project.getId();
		projectMemberRepository.delete(context.member);

		try {
			assertThatThrownBy(() -> dynamicProfileService.getProjectProfile(UUID.randomUUID()))
					.isInstanceOf(NotFoundException.class);
			assertThatThrownBy(() -> dynamicProfileService.getProjectProfile(projectId))
					.isInstanceOf(ForbiddenException.class);
		} finally {
			projectRepository.delete(context.project);
			cleanupCurrentUser(context.keycloakId);
			SecurityContextHolder.clearContext();
		}
	}

	@Test
	void dynamicProfileServiceCheckPermissionAuditsDeniedAccess() {
		TestProjectContext context = createProjectContext(ProjectRole.VIEWER, ProjectMode.ACTIVE);

		try {
			assertThatThrownBy(() -> dynamicProfileService.checkPermission(context.project.getId(), Permission.RUN_CODE))
					.isInstanceOf(ForbiddenException.class);
			assertThat(auditLogRepository.findAll()).anyMatch(log ->
					AuditAction.ACCESS_DENIED.equals(log.getAction())
							&& context.user.getId().equals(log.getUserId())
							&& context.project.getId().equals(log.getProjectId())
			);
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void dynamicProfileServiceCheckPermissionAllowsGrantedAccess() {
		TestProjectContext context = createProjectContext(ProjectRole.EDITOR, ProjectMode.ACTIVE);

		try {
			dynamicProfileService.checkPermission(context.project.getId(), Permission.RUN_CODE);
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void profileControllerReturnsCurrentProfileAndCreatesUser() throws Exception {
		String keycloakId = "profile-controller-" + UUID.randomUUID();

		try {
			mockMvc.perform(get("/api/profile/me")
							.with(authentication(authenticationWithJwt(
									jwt(keycloakId, "controller@example.com", "controller", "Controller User", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.user.keycloakId").value(keycloakId))
					.andExpect(jsonPath("$.user.email").value("controller@example.com"))
					.andExpect(jsonPath("$.user.username").value("controller"))
					.andExpect(jsonPath("$.permissions.canCreateProject").value(true))
					.andExpect(jsonPath("$.permissions.canViewAdminPanel").value(false));

			assertThat(userRepository.findByKeycloakId(keycloakId)).isPresent();
		} finally {
			cleanupCurrentUser(keycloakId);
		}
	}

	@Test
	void profileControllerReturnsProjectProfileForbiddenForNonMember() throws Exception {
		String keycloakId = "profile-project-" + UUID.randomUUID();
		UserEntity owner = createTestUser("profile-owner");

		ProjectEntity project = new ProjectEntity();
		project.setName("Profile Project");
		project.setDescription("Profile Project");
		project.setOwnerId(owner.getId());
		project.setMode(ProjectMode.ACTIVE);
		project = projectRepository.save(project);

		try {
			mockMvc.perform(get("/api/projects/{projectId}/profile", project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(keycloakId, "profile-project@example.com", "profile-project", "Profile Project User", "ROLE_ADMIN")
							))))
					.andExpect(status().isForbidden())
					.andExpect(jsonPath("$.status").value(403));
		} finally {
			projectRepository.delete(project);
			userRepository.delete(owner);
			cleanupCurrentUser(keycloakId);
		}
	}

	@Test
	void profileControllerReturnsProjectProfilePermissionsForWebIde() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.EDITOR, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(get("/api/projects/{projectId}/profile", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "editor@example.com", "editor", "Editor User", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.projectId").value(context.project.getId().toString()))
					.andExpect(jsonPath("$.projectRole").value("EDITOR"))
					.andExpect(jsonPath("$.projectMode").value("ACTIVE"))
					.andExpect(jsonPath("$.permissions.canViewProject").value(true))
					.andExpect(jsonPath("$.permissions.canEditCode").value(true))
					.andExpect(jsonPath("$.permissions.canRunCode").value(true))
					.andExpect(jsonPath("$.permissions.canViewLogs").value(true))
					.andExpect(jsonPath("$.permissions.canManageMembers").value(false))
					.andExpect(jsonPath("$.permissions.canDeleteProject").value(false))
					.andExpect(jsonPath("$.permissions.canEditProjectSettings").value(false));
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectControllerCreatesProjectAndOwnerMembership() throws Exception {
		String keycloakId = "project-create-" + UUID.randomUUID();

		try {
			MvcResult result = mockMvc.perform(post("/api/projects")
							.with(authentication(authenticationWithJwt(
									jwt(keycloakId, "creator@example.com", "creator", "Creator User", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"name\":\"Reflex demo\",\"description\":\"Demo project\"}"))
					.andExpect(status().isCreated())
					.andExpect(jsonPath("$.name").value("Reflex demo"))
					.andExpect(jsonPath("$.description").value("Demo project"))
					.andExpect(jsonPath("$.mode").value("ACTIVE"))
					.andReturn();

			UUID projectId = UUID.fromString(com.jayway.jsonpath.JsonPath.read(
					result.getResponse().getContentAsString(),
					"$.id"
			));
			UserEntity user = userRepository.findByKeycloakId(keycloakId).orElseThrow();

			assertThat(projectMemberRepository.findByProjectIdAndUserId(projectId, user.getId()))
					.isPresent()
					.get()
					.extracting(ProjectMemberEntity::getRole)
					.isEqualTo(ProjectRole.OWNER);
		} finally {
			cleanupProjectsForKeycloakId(keycloakId);
		}
	}

	@Test
	void projectControllerReturnsOnlyMyProjects() throws Exception {
		TestProjectContext ownProject = createProjectContext(ProjectRole.VIEWER, ProjectMode.ACTIVE);
		UserEntity otherOwner = createTestUser("other-owner");
		ProjectEntity otherProject = createProject(otherOwner.getId(), ProjectMode.ACTIVE);

		try {
			mockMvc.perform(get("/api/projects")
							.with(authentication(authenticationWithJwt(
									jwt(ownProject.keycloakId, "project@example.com", "project", "Project User", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$[?(@.id == '" + ownProject.project.getId() + "')]").exists())
					.andExpect(jsonPath("$[?(@.id == '" + otherProject.getId() + "')]").doesNotExist());
		} finally {
			projectRepository.delete(otherProject);
			userRepository.delete(otherOwner);
			cleanupProjectContext(ownProject);
		}
	}

	@Test
	void projectControllerGetsUpdatesAndArchivesProject() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);
		String tokenEmail = "project-owner@example.com";

		try {
			mockMvc.perform(get("/api/projects/{projectId}", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, tokenEmail, "owner", "Owner User", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.id").value(context.project.getId().toString()));

			mockMvc.perform(put("/api/projects/{projectId}", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, tokenEmail, "owner", "Owner User", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"name\":\"New name\",\"description\":\"New description\"}"))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.name").value("New name"))
					.andExpect(jsonPath("$.description").value("New description"));

			mockMvc.perform(delete("/api/projects/{projectId}", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, tokenEmail, "owner", "Owner User", "ROLE_USER")
							))))
					.andExpect(status().isNoContent());

			ProjectEntity archived = projectRepository.findById(context.project.getId()).orElseThrow();
			assertThat(archived.getMode()).isEqualTo(ProjectMode.ARCHIVED);
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectControllerRejectsUpdateWithoutPermission() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.VIEWER, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(put("/api/projects/{projectId}", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "viewer@example.com", "viewer", "Viewer User", "ROLE_ADMIN")
							)))
							.contentType("application/json")
							.content("{\"name\":\"Blocked\",\"description\":\"Blocked\"}"))
					.andExpect(status().isForbidden());
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectMemberControllerAllowsOwnerToManageMembers() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);
		UserEntity invited = createTestUser("invited-member");

		try {
			mockMvc.perform(post("/api/projects/{projectId}/members", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"email\":\"" + invited.getEmail() + "\",\"role\":\"EDITOR\"}"))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$[?(@.userId == '" + invited.getId() + "' && @.role == 'EDITOR')]").exists());

			mockMvc.perform(get("/api/projects/{projectId}/members", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$[?(@.userId == '" + invited.getId() + "')]").exists());

			mockMvc.perform(patch("/api/projects/{projectId}/members/{userId}", context.project.getId(), invited.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"role\":\"VIEWER\"}"))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.role").value("VIEWER"));

			mockMvc.perform(delete("/api/projects/{projectId}/members/{userId}", context.project.getId(), invited.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							))))
					.andExpect(status().isNoContent());

			assertThat(projectMemberRepository.findByProjectIdAndUserId(context.project.getId(), invited.getId()))
					.isEmpty();
		} finally {
			projectMemberRepository.findByProjectIdAndUserId(context.project.getId(), invited.getId())
					.ifPresent(projectMemberRepository::delete);
			userRepository.delete(invited);
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectMemberControllerRejectsDuplicateMember() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);
		UserEntity member = createTestUser("duplicate-member");
		ProjectMemberEntity existingMember = addProjectMember(context.project.getId(), member.getId(), ProjectRole.VIEWER);

		try {
			mockMvc.perform(post("/api/projects/{projectId}/members", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"email\":\"" + member.getEmail() + "\",\"role\":\"EDITOR\"}"))
					.andExpect(status().isConflict());
		} finally {
			projectMemberRepository.delete(existingMember);
			userRepository.delete(member);
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectMemberControllerRejectsMissingLocalUser() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(post("/api/projects/{projectId}/members", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"email\":\"missing@example.com\",\"role\":\"EDITOR\"}"))
					.andExpect(status().isNotFound())
					.andExpect(jsonPath("$.message").value("User must login first"));
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectMemberControllerRejectsMemberManagementWithoutPermission() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.VIEWER, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(get("/api/projects/{projectId}/members", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "viewer@example.com", "viewer", "Viewer User", "ROLE_USER")
							))))
					.andExpect(status().isForbidden());
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectMemberControllerProtectsLastOwner() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(patch("/api/projects/{projectId}/members/{userId}", context.project.getId(), context.user.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"role\":\"VIEWER\"}"))
					.andExpect(status().isBadRequest())
					.andExpect(jsonPath("$.message").value("Project must have at least one OWNER"));

			mockMvc.perform(delete("/api/projects/{projectId}/members/{userId}", context.project.getId(), context.user.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							))))
					.andExpect(status().isBadRequest())
					.andExpect(jsonPath("$.message").value("Project must have at least one OWNER"));
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void projectMemberControllerAllowsUserToRemoveSelfWhenNotLastOwner() throws Exception {
		TestProjectContext ownerContext = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);
		UserEntity editor = createTestUser("self-remove");
		ProjectMemberEntity editorMembership = addProjectMember(ownerContext.project.getId(), editor.getId(), ProjectRole.EDITOR);

		try {
			mockMvc.perform(delete("/api/projects/{projectId}/members/{userId}", ownerContext.project.getId(), editor.getId())
							.with(authentication(authenticationWithJwt(
									jwt(editor.getKeycloakId(), editor.getEmail(), editor.getUsername(), editor.getDisplayName(), "ROLE_USER")
							))))
					.andExpect(status().isNoContent());

			assertThat(projectMemberRepository.findByProjectIdAndUserId(ownerContext.project.getId(), editor.getId()))
					.isEmpty();
		} finally {
			projectMemberRepository.findById(editorMembership.getId()).ifPresent(projectMemberRepository::delete);
			cleanupCurrentUser(editor.getKeycloakId());
			cleanupProjectContext(ownerContext);
		}
	}

	@Test
	void runCodeControllerAllowsOwnerToRunActiveProject() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.OWNER, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(post("/api/projects/{projectId}/run", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "owner@example.com", "owner", "Owner User", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.status").value("SUCCESS"))
					.andExpect(jsonPath("$.output").value("Run is allowed"));

			assertThat(auditLogRepository.findAll()).anyMatch(log ->
					AuditAction.PROJECT_CODE_RUN == log.getAction()
							&& context.user.getId().equals(log.getUserId())
							&& context.project.getId().equals(log.getProjectId())
			);
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void runCodeControllerAllowsEditorToRunActiveProject() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.EDITOR, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(post("/api/projects/{projectId}/run", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "editor@example.com", "editor", "Editor User", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.status").value("SUCCESS"))
					.andExpect(jsonPath("$.output").value("Run is allowed"));
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void runCodeControllerRejectsViewer() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.VIEWER, ProjectMode.ACTIVE);

		try {
			mockMvc.perform(post("/api/projects/{projectId}/run", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "viewer@example.com", "viewer", "Viewer User", "ROLE_USER")
							))))
					.andExpect(status().isForbidden());
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void runCodeControllerRejectsEditorInReadOnlyProject() throws Exception {
		TestProjectContext context = createProjectContext(ProjectRole.EDITOR, ProjectMode.READ_ONLY);

		try {
			mockMvc.perform(post("/api/projects/{projectId}/run", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, "editor@example.com", "editor", "Editor User", "ROLE_USER")
							))))
					.andExpect(status().isForbidden());
		} finally {
			cleanupProjectContext(context);
		}
	}

	@Test
	void runCodeControllerRejectsArchivedProjectForAllRoles() throws Exception {
		assertRunForbidden(ProjectRole.OWNER, ProjectMode.ARCHIVED);
		assertRunForbidden(ProjectRole.EDITOR, ProjectMode.ARCHIVED);
		assertRunForbidden(ProjectRole.VIEWER, ProjectMode.ARCHIVED);
	}

	@Test
	void mainIdentityAndDynamicProfileScenariosWorkCorrectly() throws Exception {
		String student1KeycloakId = "student1-" + UUID.randomUUID();
		String student2KeycloakId = "student2-" + UUID.randomUUID();
		String student3KeycloakId = "student3-" + UUID.randomUUID();
		String outsiderKeycloakId = "outsider-" + UUID.randomUUID();
		UUID projectId = null;

		try {
			mockMvc.perform(get("/api/profile/me")
							.with(authentication(authenticationWithJwt(
									jwt(student1KeycloakId, "student1@example.com", "student1", "Student One", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.globalRoles[?(@ == 'ROLE_USER')]").exists())
					.andExpect(jsonPath("$.permissions.canCreateProject").value(true));

			UserEntity student1 = userRepository.findByKeycloakId(student1KeycloakId).orElseThrow();

			MvcResult createProjectResult = mockMvc.perform(post("/api/projects")
							.with(authentication(authenticationWithJwt(
									jwt(student1KeycloakId, "student1@example.com", "student1", "Student One", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"name\":\"Stage 15 project\",\"description\":\"Main scenario project\"}"))
					.andExpect(status().isCreated())
					.andExpect(jsonPath("$.mode").value("ACTIVE"))
					.andReturn();

			projectId = UUID.fromString(com.jayway.jsonpath.JsonPath.read(
					createProjectResult.getResponse().getContentAsString(),
					"$.id"
			));

			assertThat(projectMemberRepository.findByProjectIdAndUserId(projectId, student1.getId()))
					.isPresent()
					.get()
					.extracting(ProjectMemberEntity::getRole)
					.isEqualTo(ProjectRole.OWNER);

			mockMvc.perform(get("/api/projects/{projectId}/profile", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student1KeycloakId, "student1@example.com", "student1", "Student One", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.projectRole").value("OWNER"))
					.andExpect(jsonPath("$.permissions.canViewProject").value(true))
					.andExpect(jsonPath("$.permissions.canEditCode").value(true))
					.andExpect(jsonPath("$.permissions.canRunCode").value(true))
					.andExpect(jsonPath("$.permissions.canViewLogs").value(true))
					.andExpect(jsonPath("$.permissions.canManageMembers").value(true))
					.andExpect(jsonPath("$.permissions.canDeleteProject").value(true))
					.andExpect(jsonPath("$.permissions.canEditProjectSettings").value(true));

			mockMvc.perform(get("/api/profile/me")
							.with(authentication(authenticationWithJwt(
									jwt(student2KeycloakId, "student2@example.com", "student2", "Student Two", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.user.email").value("student2@example.com"));

			UserEntity student2 = userRepository.findByKeycloakId(student2KeycloakId).orElseThrow();

			mockMvc.perform(post("/api/projects/{projectId}/members", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student1KeycloakId, "student1@example.com", "student1", "Student One", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"email\":\"student2@example.com\",\"role\":\"EDITOR\"}"))
					.andExpect(status().isOk());

			mockMvc.perform(get("/api/projects/{projectId}/profile", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student2KeycloakId, "student2@example.com", "student2", "Student Two", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.projectRole").value("EDITOR"))
					.andExpect(jsonPath("$.permissions.canViewProject").value(true))
					.andExpect(jsonPath("$.permissions.canEditCode").value(true))
					.andExpect(jsonPath("$.permissions.canRunCode").value(true))
					.andExpect(jsonPath("$.permissions.canViewLogs").value(true))
					.andExpect(jsonPath("$.permissions.canManageMembers").value(false))
					.andExpect(jsonPath("$.permissions.canDeleteProject").value(false))
					.andExpect(jsonPath("$.permissions.canEditProjectSettings").value(false));

			mockMvc.perform(post("/api/projects/{projectId}/members", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student2KeycloakId, "student2@example.com", "student2", "Student Two", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"email\":\"student3@example.com\",\"role\":\"VIEWER\"}"))
					.andExpect(status().isForbidden());

			mockMvc.perform(get("/api/profile/me")
							.with(authentication(authenticationWithJwt(
									jwt(student3KeycloakId, "student3@example.com", "student3", "Student Three", "ROLE_USER")
							))))
					.andExpect(status().isOk());

			UserEntity student3 = userRepository.findByKeycloakId(student3KeycloakId).orElseThrow();

			mockMvc.perform(post("/api/projects/{projectId}/members", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student1KeycloakId, "student1@example.com", "student1", "Student One", "ROLE_USER")
							)))
							.contentType("application/json")
							.content("{\"email\":\"student3@example.com\",\"role\":\"VIEWER\"}"))
					.andExpect(status().isOk());

			mockMvc.perform(get("/api/projects/{projectId}/profile", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student3KeycloakId, "student3@example.com", "student3", "Student Three", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.projectRole").value("VIEWER"))
					.andExpect(jsonPath("$.permissions.canViewProject").value(true))
					.andExpect(jsonPath("$.permissions.canEditCode").value(false))
					.andExpect(jsonPath("$.permissions.canRunCode").value(false))
					.andExpect(jsonPath("$.permissions.canViewLogs").value(false))
					.andExpect(jsonPath("$.permissions.canManageMembers").value(false))
					.andExpect(jsonPath("$.permissions.canDeleteProject").value(false))
					.andExpect(jsonPath("$.permissions.canEditProjectSettings").value(false));

			mockMvc.perform(post("/api/projects/{projectId}/run", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student3KeycloakId, "student3@example.com", "student3", "Student Three", "ROLE_USER")
							))))
					.andExpect(status().isForbidden());

			UUID scenarioProjectId = projectId;
			assertThat(auditLogRepository.findAll()).anyMatch(log ->
					AuditAction.ACCESS_DENIED == log.getAction()
							&& student3.getId().equals(log.getUserId())
							&& scenarioProjectId.equals(log.getProjectId())
			);

			ProjectEntity readOnlyProject = projectRepository.findById(projectId).orElseThrow();
			readOnlyProject.setMode(ProjectMode.READ_ONLY);
			projectRepository.save(readOnlyProject);

			mockMvc.perform(get("/api/projects/{projectId}/profile", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(student2KeycloakId, "student2@example.com", "student2", "Student Two", "ROLE_USER")
							))))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.projectMode").value("READ_ONLY"))
					.andExpect(jsonPath("$.permissions.canEditCode").value(false))
					.andExpect(jsonPath("$.permissions.canRunCode").value(false));

			mockMvc.perform(delete("/api/projects/{projectId}/members/{userId}", projectId, student1.getId())
							.with(authentication(authenticationWithJwt(
									jwt(student1KeycloakId, "student1@example.com", "student1", "Student One", "ROLE_USER")
							))))
					.andExpect(status().isBadRequest())
					.andExpect(jsonPath("$.message").value("Project must have at least one OWNER"));

			mockMvc.perform(get("/api/profile/me")
							.with(authentication(authenticationWithJwt(
									jwt(outsiderKeycloakId, "outsider@example.com", "outsider", "Outsider User", "ROLE_USER")
							))))
					.andExpect(status().isOk());

			mockMvc.perform(get("/api/projects/{projectId}", projectId)
							.with(authentication(authenticationWithJwt(
									jwt(outsiderKeycloakId, "outsider@example.com", "outsider", "Outsider User", "ROLE_USER")
							))))
					.andExpect(status().isForbidden());

			mockMvc.perform(get("/api/projects"))
					.andExpect(status().isUnauthorized());
		} finally {
			if (projectId != null) {
				UUID finalProjectId = projectId;
				auditLogRepository.findAll().stream()
						.filter(log -> finalProjectId.equals(log.getProjectId()))
						.forEach(auditLogRepository::delete);
				projectMemberRepository.findAllByProjectId(projectId).forEach(projectMemberRepository::delete);
				projectRepository.findById(projectId).ifPresent(projectRepository::delete);
			}
			cleanupCurrentUser(student1KeycloakId);
			cleanupCurrentUser(student2KeycloakId);
			cleanupCurrentUser(student3KeycloakId);
			cleanupCurrentUser(outsiderKeycloakId);
			SecurityContextHolder.clearContext();
		}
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

	private TestProjectContext createProjectContext(ProjectRole role, ProjectMode mode) {
		String keycloakId = "project-profile-" + UUID.randomUUID();
		setCurrentAuthentication(keycloakId, "project@example.com", "project", "Project User", "ROLE_ADMIN");
		UserEntity user = currentUserService.getOrCreateCurrentUser();

		ProjectEntity project = new ProjectEntity();
		project = createProject(user.getId(), mode);

		ProjectMemberEntity member = new ProjectMemberEntity();
		member.setProjectId(project.getId());
		member.setUserId(user.getId());
		member.setRole(role);
		member = projectMemberRepository.save(member);

		return new TestProjectContext(keycloakId, user, project, member);
	}

	private ProjectEntity createProject(UUID ownerId, ProjectMode mode) {
		ProjectEntity project = new ProjectEntity();
		project.setName("Project " + UUID.randomUUID());
		project.setDescription("Test project");
		project.setOwnerId(ownerId);
		project.setMode(mode);
		return projectRepository.save(project);
	}

	private ProjectMemberEntity addProjectMember(UUID projectId, UUID userId, ProjectRole role) {
		ProjectMemberEntity member = new ProjectMemberEntity();
		member.setProjectId(projectId);
		member.setUserId(userId);
		member.setRole(role);
		return projectMemberRepository.save(member);
	}

	private void assertRunForbidden(ProjectRole role, ProjectMode mode) throws Exception {
		TestProjectContext context = createProjectContext(role, mode);
		String roleName = role.name().toLowerCase();

		try {
			mockMvc.perform(post("/api/projects/{projectId}/run", context.project.getId())
							.with(authentication(authenticationWithJwt(
									jwt(context.keycloakId, roleName + "@example.com", roleName, roleName, "ROLE_USER")
							))))
					.andExpect(status().isForbidden());
		} finally {
			cleanupProjectContext(context);
		}
	}

	private void cleanupProjectsForKeycloakId(String keycloakId) {
		userRepository.findByKeycloakId(keycloakId).ifPresent(user -> {
			projectMemberRepository.findAllByUserId(user.getId()).forEach(member -> {
				auditLogRepository.findAll().stream()
						.filter(log -> member.getProjectId().equals(log.getProjectId()))
						.forEach(auditLogRepository::delete);
				projectMemberRepository.findAllByProjectId(member.getProjectId()).forEach(projectMemberRepository::delete);
				projectRepository.findById(member.getProjectId()).ifPresent(projectRepository::delete);
			});
			cleanupCurrentUser(keycloakId);
		});
	}

	private void cleanupProjectContext(TestProjectContext context) {
		auditLogRepository.findAll().stream()
				.filter(log -> context.user.getId().equals(log.getUserId())
						|| context.project.getId().equals(log.getProjectId()))
				.forEach(auditLogRepository::delete);
		projectMemberRepository.findAllByProjectId(context.project.getId()).forEach(projectMemberRepository::delete);
		projectRepository.delete(context.project);
		cleanupCurrentUser(context.keycloakId);
		SecurityContextHolder.clearContext();
	}

	private void cleanupCurrentUser(String keycloakId) {
		userRepository.findByKeycloakId(keycloakId).ifPresent(user -> {
			auditLogRepository.findAll().stream()
					.filter(log -> user.getId().equals(log.getUserId()))
					.forEach(auditLogRepository::delete);
			userRepository.delete(user);
		});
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

	private record TestProjectContext(
			String keycloakId,
			UserEntity user,
			ProjectEntity project,
			ProjectMemberEntity member
	) {
	}
}
