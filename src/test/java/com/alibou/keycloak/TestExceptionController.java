package com.alibou.keycloak;

import com.alibou.keycloak.common.BadRequestException;
import com.alibou.keycloak.common.ConflictException;
import com.alibou.keycloak.common.ForbiddenException;
import com.alibou.keycloak.common.NotFoundException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/public/test-errors")
class TestExceptionController {
    @GetMapping("/bad-request")
    void badRequest() {
        throw new BadRequestException("Bad request");
    }

    @GetMapping("/forbidden")
    void forbidden() {
        throw new ForbiddenException("Forbidden");
    }

    @GetMapping("/not-found")
    void notFound() {
        throw new NotFoundException("Not found");
    }

    @GetMapping("/conflict")
    void conflict() {
        throw new ConflictException("Conflict");
    }

    @GetMapping("/unexpected")
    void unexpected() {
        throw new IllegalStateException("Unexpected");
    }
}
