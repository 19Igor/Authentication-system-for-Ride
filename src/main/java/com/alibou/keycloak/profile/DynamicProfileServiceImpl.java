package com.alibou.keycloak.profile;

import com.alibou.keycloak.audit.AuditAction;
import com.alibou.keycloak.audit.AuditService;
import com.alibou.keycloak.common.ForbiddenException;
import com.alibou.keycloak.common.NotFoundException;
import com.alibou.keycloak.member.ProjectMemberEntity;
import com.alibou.keycloak.member.ProjectMemberRepository;
import com.alibou.keycloak.member.ProjectRole;
import com.alibou.keycloak.project.ProjectEntity;
import com.alibou.keycloak.project.ProjectMode;
import com.alibou.keycloak.project.ProjectRepository;
import com.alibou.keycloak.security.CurrentUserService;
import com.alibou.keycloak.user.UserDto;
import com.alibou.keycloak.user.UserEntity;
import org.springframework.stereotype.Service;

import java.util.Set;
import java.util.UUID;

@Service
public class DynamicProfileServiceImpl implements DynamicProfileService {
    private final CurrentUserService currentUserService;
    private final ProjectRepository projectRepository;
    private final ProjectMemberRepository projectMemberRepository;
    private final AuditService auditService;

    public DynamicProfileServiceImpl(
            CurrentUserService currentUserService,
            ProjectRepository projectRepository,
            ProjectMemberRepository projectMemberRepository,
            AuditService auditService
    ) {
        this.currentUserService = currentUserService;
        this.projectRepository = projectRepository;
        this.projectMemberRepository = projectMemberRepository;
        this.auditService = auditService;
    }

    @Override
    public UserProfileResponse getCurrentUserProfile() {
        UserEntity user = currentUserService.getOrCreateCurrentUser();
        Set<String> roles = currentUserService.getCurrentUserRoles();

        UserProfilePermissionsDto permissions = new UserProfilePermissionsDto(
                roles.contains("ROLE_USER") || roles.contains("ROLE_ADMIN"),
                roles.contains("ROLE_ADMIN")
        );

        auditService.log(AuditAction.PROFILE_REQUESTED, user.getId(), null, null);

        return new UserProfileResponse(toDto(user), roles, permissions);
    }

    @Override
    public ProjectDynamicProfileResponse getProjectProfile(UUID projectId) {
        UserEntity user = currentUserService.getOrCreateCurrentUser();
        ProjectEntity project = projectRepository.findById(projectId)
                .orElseThrow(() -> new NotFoundException("Project not found"));

        ProjectMemberEntity member = projectMemberRepository.findByProjectIdAndUserId(projectId, user.getId())
                .orElseThrow(() -> new ForbiddenException("User is not a project member"));

        ProjectPermissionsDto permissions = permissions(member.getRole(), project.getMode());

        return new ProjectDynamicProfileResponse(projectId, member.getRole(), project.getMode(), permissions);
    }

    @Override
    public void checkPermission(UUID projectId, Permission permission) {
        UserEntity user = currentUserService.getOrCreateCurrentUser();
        ProjectDynamicProfileResponse profile = getProjectProfile(projectId);

        if (!hasPermission(profile.permissions(), permission)) {
            auditService.log(AuditAction.ACCESS_DENIED, user.getId(), projectId, "Missing permission " + permission);
            throw new ForbiddenException("User does not have permission " + permission + " for this project");
        }
    }

    private UserDto toDto(UserEntity user) {
        return new UserDto(
                user.getId(),
                user.getKeycloakId(),
                user.getEmail(),
                user.getUsername(),
                user.getDisplayName()
        );
    }

    private ProjectPermissionsDto permissions(ProjectRole role, ProjectMode mode) {
        if (mode == ProjectMode.ARCHIVED) {
            return new ProjectPermissionsDto(
                true,
                false,
                false,
                false,
                false,
                false,
                false);
        }

        ProjectPermissionsDto activePermissions = activePermissions(role);
        if (mode == ProjectMode.READ_ONLY) {
            return new ProjectPermissionsDto(
                    activePermissions.canViewProject(),
                    false,
                    false,
                    activePermissions.canViewLogs(),
                    role == ProjectRole.OWNER,
                    false,
                    false
            );
        }

        return activePermissions;
    }

    private ProjectPermissionsDto activePermissions(ProjectRole role) {
        return switch (role) {
            case OWNER -> new ProjectPermissionsDto(true, true, true, true, true, true, true);
            case EDITOR -> new ProjectPermissionsDto(true, true, true, true, false, false, false);
            case VIEWER -> new ProjectPermissionsDto(true, false, false, false, false, false, false);
        };
    }

    private boolean hasPermission(ProjectPermissionsDto permissions, Permission permission) {
        return switch (permission) {
            case VIEW_PROJECT -> permissions.canViewProject();
            case EDIT_CODE -> permissions.canEditCode();
            case RUN_CODE -> permissions.canRunCode();
            case VIEW_LOGS -> permissions.canViewLogs();
            case MANAGE_MEMBERS -> permissions.canManageMembers();
            case DELETE_PROJECT -> permissions.canDeleteProject();
            case EDIT_PROJECT_SETTINGS -> permissions.canEditProjectSettings();
        };
    }
}
