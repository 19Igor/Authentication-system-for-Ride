package com.alibou.keycloak.project;

import com.alibou.keycloak.audit.AuditAction;
import com.alibou.keycloak.audit.AuditService;
import com.alibou.keycloak.common.NotFoundException;
import com.alibou.keycloak.member.ProjectMemberEntity;
import com.alibou.keycloak.member.ProjectMemberRepository;
import com.alibou.keycloak.member.ProjectRole;
import com.alibou.keycloak.profile.DynamicProfileService;
import com.alibou.keycloak.profile.Permission;
import com.alibou.keycloak.security.CurrentUserService;
import com.alibou.keycloak.user.UserEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
public class ProjectServiceImpl implements ProjectService {
    private final CurrentUserService currentUserService;
    private final ProjectRepository projectRepository;
    private final ProjectMemberRepository projectMemberRepository;
    private final DynamicProfileService dynamicProfileService;
    private final AuditService auditService;

    public ProjectServiceImpl(
            CurrentUserService currentUserService,
            ProjectRepository projectRepository,
            ProjectMemberRepository projectMemberRepository,
            DynamicProfileService dynamicProfileService,
            AuditService auditService
    ) {
        this.currentUserService = currentUserService;
        this.projectRepository = projectRepository;
        this.projectMemberRepository = projectMemberRepository;
        this.dynamicProfileService = dynamicProfileService;
        this.auditService = auditService;
    }

    @Override
    @Transactional(readOnly = true)
    public List<ProjectDto> getMyProjects() {
        UserEntity user = currentUserService.getOrCreateCurrentUser();
        List<UUID> projectIds = projectMemberRepository.findAllByUserId(user.getId()).stream()
                .map(ProjectMemberEntity::getProjectId)
                .toList();

        return projectRepository.findAllByIdIn(projectIds).stream()
                .map(this::toDto)
                .toList();
    }

    @Override
    @Transactional
    public ProjectDto createProject(CreateProjectRequest request) {
        UserEntity user = currentUserService.getOrCreateCurrentUser();

        ProjectEntity project = new ProjectEntity();
        project.setName(request.name());
        project.setDescription(request.description());
        project.setOwnerId(user.getId());
        project.setMode(ProjectMode.ACTIVE);
        project = projectRepository.save(project);

        ProjectMemberEntity member = new ProjectMemberEntity();
        member.setProjectId(project.getId());
        member.setUserId(user.getId());
        member.setRole(ProjectRole.OWNER);
        projectMemberRepository.save(member);

        auditService.log(AuditAction.PROJECT_CREATED, user.getId(), project.getId(), null);

        return toDto(project);
    }

    @Override
    @Transactional
    public ProjectDto getProject(UUID projectId) {
        dynamicProfileService.checkPermission(projectId, Permission.VIEW_PROJECT);
        ProjectEntity project = getProjectOrThrow(projectId);
        UserEntity user = currentUserService.getOrCreateCurrentUser();
        auditService.log(AuditAction.PROJECT_OPENED, user.getId(), projectId, null);
        return toDto(project);
    }

    @Override
    @Transactional
    public ProjectDto updateProject(UUID projectId, UpdateProjectRequest request) {
        dynamicProfileService.checkPermission(projectId, Permission.EDIT_PROJECT_SETTINGS);
        ProjectEntity project = getProjectOrThrow(projectId);
        UserEntity user = currentUserService.getOrCreateCurrentUser();

        project.setName(request.name());
        project.setDescription(request.description());
        project = projectRepository.save(project);

        auditService.log(AuditAction.PROJECT_UPDATED, user.getId(), projectId, null);

        return toDto(project);
    }

    @Override
    @Transactional
    public void archiveProject(UUID projectId) {
        dynamicProfileService.checkPermission(projectId, Permission.DELETE_PROJECT);
        ProjectEntity project = getProjectOrThrow(projectId);
        UserEntity user = currentUserService.getOrCreateCurrentUser();

        project.setMode(ProjectMode.ARCHIVED);
        projectRepository.save(project);

        auditService.log(AuditAction.PROJECT_ARCHIVED, user.getId(), projectId, null);
    }

    private ProjectEntity getProjectOrThrow(UUID projectId) {
        return projectRepository.findById(projectId)
                .orElseThrow(() -> new NotFoundException("Project not found"));
    }

    private ProjectDto toDto(ProjectEntity project) {
        return new ProjectDto(
                project.getId(),
                project.getName(),
                project.getDescription(),
                project.getOwnerId(),
                project.getMode(),
                project.getCreatedAt(),
                project.getUpdatedAt()
        );
    }
}
