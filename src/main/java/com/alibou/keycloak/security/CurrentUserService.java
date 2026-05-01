package com.alibou.keycloak.security;

import com.alibou.keycloak.user.UserEntity;
import com.alibou.keycloak.user.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class CurrentUserService {
    private final UserRepository userRepository;

    public CurrentUserService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Transactional
    public UserEntity getOrCreateCurrentUser() {
        Jwt jwt = getCurrentJwt();

        String keycloakId = jwt.getSubject();
        if (keycloakId == null || keycloakId.isBlank()) {
            throw new UnauthorizedException("JWT subject is missing");
        }

        UserEntity user = userRepository.findByKeycloakId(keycloakId)
                .orElseGet(() -> {
                    UserEntity newUser = new UserEntity();
                    newUser.setKeycloakId(keycloakId);
                    return newUser;
                });

        user.setEmail(jwt.getClaimAsString("email"));
        user.setUsername(jwt.getClaimAsString("preferred_username"));
        user.setDisplayName(jwt.getClaimAsString("name"));
        user.setLastLoginAt(Instant.now());

        return userRepository.save(user);
    }

    public Set<String> getCurrentUserRoles() {
        Authentication authentication = getAuthentication();

        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());
    }

    private Jwt getCurrentJwt() {
        Object principal = getAuthentication().getPrincipal();
        if (principal instanceof Jwt jwt) {
            return jwt;
        }

        throw new UnauthorizedException("User is not authenticated");
    }

    private Authentication getAuthentication() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new UnauthorizedException("User is not authenticated");
        }

        return authentication;
    }
}
