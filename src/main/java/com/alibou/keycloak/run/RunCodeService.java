package com.alibou.keycloak.run;

import java.util.UUID;

public interface RunCodeService {
    RunCodeResponse run(UUID projectId);
}
