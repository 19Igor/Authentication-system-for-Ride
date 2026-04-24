package com.alibou.keycloak;

import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

public class AudienceValidator implements OAuth2TokenValidator<Jwt> {

    private final Set<String> expectedAudiences;
    private final OAuth2Error invalidAudience = new OAuth2Error(
            "invalid_token",
            "Token does not contain any expected audience",
            null
    );

    public AudienceValidator(List<String> expectedAudiences) {
        this.expectedAudiences = expectedAudiences == null
                ? Set.of()
                : expectedAudiences.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .collect(Collectors.toSet());
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        if (expectedAudiences.isEmpty()) {
            return OAuth2TokenValidatorResult.success();
        }

        List<String> tokenAudiences = jwt.getAudience();
        boolean hasAnyExpectedAudience = tokenAudiences.stream()
                .anyMatch(expectedAudiences::contains);

        return hasAnyExpectedAudience
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(invalidAudience);
    }
}
