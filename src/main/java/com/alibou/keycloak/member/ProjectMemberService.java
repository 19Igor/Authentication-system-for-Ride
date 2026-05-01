package com.alibou.keycloak.member;

import java.util.List;
import java.util.UUID;

public interface ProjectMemberService {
    List<ProjectMemberDto> getProjectMembers(UUID projectId);

    List<ProjectMemberDto> addMember(UUID projectId, AddProjectMemberRequest request);

    ProjectMemberDto updateMemberRole(UUID projectId, UUID userId, UpdateProjectMemberRoleRequest request);

    void removeMember(UUID projectId, UUID userId);
}
