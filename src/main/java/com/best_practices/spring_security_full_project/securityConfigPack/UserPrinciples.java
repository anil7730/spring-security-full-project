package com.best_practices.spring_security_full_project.securityConfigPack;

import com.best_practices.spring_security_full_project.userPack.Users;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * Custom UserDetails implementation that wraps the Users entity
 * Provides Spring Security with user authentication and authorization information
 * Implements UserDetails interface to integrate with Spring Security framework
 */
public class UserPrinciples implements UserDetails {
    
    // The Users entity containing user information from database
    private Users users;
    
    /**
     * Constructor to create UserPrinciples from Users entity
     * @param users Users entity from database
     */
    public UserPrinciples(Users users){
        this.users = users;
    }

    /**
     * Returns the authorities (roles/permissions) granted to the user
     * Converts database roles to Spring Security GrantedAuthority objects
     * @return Collection of GrantedAuthority representing user roles
     */
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        // Convert user roles from database to Spring Security authorities
        // Each role name (ROLE_USER, ROLE_ADMIN) becomes a SimpleGrantedAuthority
        return users.getRoles().stream()
                .map(role -> new SimpleGrantedAuthority(role.getName().name()))
                .toList();
    }

    /**
     * Returns the password used to authenticate the user
     * @return String encrypted password from database
     */
    @Override
    public String getPassword() {
        // Return the encrypted password stored in database
        return users.getPassword();
    }

    /**
     * Returns the username used to authenticate the user
     * @return String username from database
     */
    @Override
    public String getUsername() {
        // Return the username stored in database
        return users.getUserName();
    }

    /**
     * Indicates whether the user's account has expired
     * @return boolean true if account is non-expired (always true in this implementation)
     */
    @Override
    public boolean isAccountNonExpired() {
        // Account never expires in this implementation
        // In production, you might check an expiration date from database
        return true;
    }

    /**
     * Indicates whether the user is locked or unlocked
     * @return boolean true if account is non-locked (always true in this implementation)
     */
    @Override
    public boolean isAccountNonLocked() {
        // Account is never locked in this implementation
        // In production, you might implement account locking after failed login attempts
        return true;
    }

    /**
     * Indicates whether the user's credentials (password) has expired
     * @return boolean true if credentials are non-expired (always true in this implementation)
     */
    @Override
    public boolean isCredentialsNonExpired() {
        // Credentials never expire in this implementation
        // In production, you might enforce password expiration policies
        return true;
    }

    /**
     * Indicates whether the user is enabled or disabled
     * @return boolean true if user is enabled (always true in this implementation)
     */
    @Override
    public boolean isEnabled() {
        // User is always enabled in this implementation
        // In production, you might have an 'active' flag in database to disable users
        return true;
    }
}
