package com.alibou.keycloak.run;

import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/projects/{projectId}/run")
public class RunCodeController {
    private final RunCodeService runCodeService;

    public RunCodeController(RunCodeService runCodeService) {
        this.runCodeService = runCodeService;
    }

    @PostMapping
    public RunCodeResponse run(@PathVariable UUID projectId) {
        return runCodeService.run(projectId);
    }
}
