package com.alibou.keycloak.member;

import com.alibou.keycloak.audit.AuditAction;
import com.alibou.keycloak.audit.AuditService;
import com.alibou.keycloak.common.BadRequestException;
import com.alibou.keycloak.common.ConflictException;
import com.alibou.keycloak.common.NotFoundException;
import com.alibou.keycloak.profile.DynamicProfileService;
import com.alibou.keycloak.profile.Permission;
import com.alibou.keycloak.security.CurrentUserService;
import com.alibou.keycloak.user.UserEntity;
import com.alibou.keycloak.user.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class ProjectMemberServiceImpl implements ProjectMemberService {
    private final ProjectMemberRepository projectMemberRepository;
    private final UserRepository userRepository;
    private final DynamicProfileService dynamicProfileService;
    private final CurrentUserService currentUserService;
    private final AuditService auditService;

    public ProjectMemberServiceImpl(
            ProjectMemberRepository projectMemberRepository,
            UserRepository userRepository,
            DynamicProfileService dynamicProfileService,
            CurrentUserService currentUserService,
            AuditService auditService
    ) {
        this.projectMemberRepository = projectMemberRepository;
        this.userRepository = userRepository;
        this.dynamicProfileService = dynamicProfileService;
        this.currentUserService = currentUserService;
        this.auditService = auditService;
    }

    @Override
    @Transactional(readOnly = true)
    public List<ProjectMemberDto> getProjectMembers(UUID projectId) {
        dynamicProfileService.checkPermission(projectId, Permission.MANAGE_MEMBERS);
        return getProjectMemberDtos(projectId);
    }

    @Override
    @Transactional
    public List<ProjectMemberDto> addMember(UUID projectId, AddProjectMemberRequest request) {
        dynamicProfileService.checkPermission(projectId, Permission.MANAGE_MEMBERS);
        UserEntity currentUser = currentUserService.getOrCreateCurrentUser();
        UserEntity user = userRepository.findByEmail(request.email())
                .orElseThrow(() -> new NotFoundException("User must login first"));

        if (projectMemberRepository.existsByProjectIdAndUserId(projectId, user.getId())) {
            throw new ConflictException("User is already a project member");
        }

        ProjectMemberEntity member = new ProjectMemberEntity();
        member.setProjectId(projectId);
        member.setUserId(user.getId());
        member.setRole(request.role());
        projectMemberRepository.save(member);

        auditService.log(AuditAction.PROJECT_MEMBER_ADDED, currentUser.getId(), projectId, user.getId().toString());

        return getProjectMemberDtos(projectId);
    }

    @Override
    @Transactional
    public ProjectMemberDto updateMemberRole(UUID projectId, UUID userId, UpdateProjectMemberRoleRequest request) {
        dynamicProfileService.checkPermission(projectId, Permission.MANAGE_MEMBERS);
        UserEntity currentUser = currentUserService.getOrCreateCurrentUser();
        ProjectMemberEntity member = getMemberOrThrow(projectId, userId);

        if (member.getRole() == ProjectRole.OWNER
                && request.role() != ProjectRole.OWNER
                && isLastOwner(projectId)) {
            throw new BadRequestException("Project must have at least one OWNER");
        }

        member.setRole(request.role());
        member = projectMemberRepository.save(member);

        auditService.log(AuditAction.PROJECT_MEMBER_ROLE_CHANGED, currentUser.getId(), projectId, userId.toString());

        return toDto(member, getUserOrThrow(member.getUserId()));
    }

    @Override
    @Transactional
    public void removeMember(UUID projectId, UUID userId) {
        UserEntity currentUser = currentUserService.getOrCreateCurrentUser();
        if (!currentUser.getId().equals(userId)) {
            dynamicProfileService.checkPermission(projectId, Permission.MANAGE_MEMBERS);
        }

        ProjectMemberEntity member = getMemberOrThrow(projectId, userId);

        if (member.getRole() == ProjectRole.OWNER && isLastOwner(projectId)) {
            throw new BadRequestException("Project must have at least one OWNER");
        }

        projectMemberRepository.delete(member);

        auditService.log(AuditAction.PROJECT_MEMBER_REMOVED, currentUser.getId(), projectId, userId.toString());
    }

    private List<ProjectMemberDto> getProjectMemberDtos(UUID projectId) {
        List<ProjectMemberEntity> members = projectMemberRepository.findAllByProjectId(projectId);
        Map<UUID, UserEntity> usersById = userRepository.findAllById(
                        members.stream().map(ProjectMemberEntity::getUserId).toList()
                ).stream()
                .collect(Collectors.toMap(UserEntity::getId, Function.identity()));

        return members.stream()
                .map(member -> toDto(member, usersById.get(member.getUserId())))
                .toList();
    }

    private ProjectMemberEntity getMemberOrThrow(UUID projectId, UUID userId) {
        return projectMemberRepository.findByProjectIdAndUserId(projectId, userId)
                .orElseThrow(() -> new NotFoundException("Project member not found"));
    }

    private UserEntity getUserOrThrow(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new NotFoundException("User not found"));
    }

    private boolean isLastOwner(UUID projectId) {
        return projectMemberRepository.countByProjectIdAndRole(projectId, ProjectRole.OWNER) == 1;
    }

    private ProjectMemberDto toDto(ProjectMemberEntity member, UserEntity user) {
        return new ProjectMemberDto(
                member.getId(),
                member.getProjectId(),
                member.getUserId(),
                user == null ? null : user.getEmail(),
                user == null ? null : user.getUsername(),
                member.getRole()
        );
    }
}
