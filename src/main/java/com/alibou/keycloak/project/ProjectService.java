package com.alibou.keycloak.project;

import java.util.List;
import java.util.UUID;

public interface ProjectService {
    List<ProjectDto> getMyProjects();

    ProjectDto createProject(CreateProjectRequest request);

    ProjectDto getProject(UUID projectId);

    ProjectDto updateProject(UUID projectId, UpdateProjectRequest request);

    void archiveProject(UUID projectId);
}
