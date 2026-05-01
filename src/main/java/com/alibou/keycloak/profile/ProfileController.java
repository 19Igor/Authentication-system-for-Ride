package com.alibou.keycloak.profile;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping
public class ProfileController {
    private final DynamicProfileService dynamicProfileService;

    public ProfileController(DynamicProfileService dynamicProfileService) {
        this.dynamicProfileService = dynamicProfileService;
    }

    @GetMapping("/api/profile/me")
    public UserProfileResponse getCurrentUserProfile() {
        return dynamicProfileService.getCurrentUserProfile();
    }

    @GetMapping("/api/projects/{projectId}/profile")
    public ProjectDynamicProfileResponse getProjectProfile(@PathVariable UUID projectId) {
        return dynamicProfileService.getProjectProfile(projectId);
    }
}
