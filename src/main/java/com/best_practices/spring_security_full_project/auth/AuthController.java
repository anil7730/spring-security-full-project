package com.best_practices.spring_security_full_project.auth;

import com.best_practices.spring_security_full_project.TokenBlacklistService;
import com.best_practices.spring_security_full_project.dtos.AuthRequest;
import com.best_practices.spring_security_full_project.dtos.AuthResponse;
import com.best_practices.spring_security_full_project.dtos.LogoutRequest;
import com.best_practices.spring_security_full_project.dtos.RefreshTokenRequest;
import com.best_practices.spring_security_full_project.jwtConfigs.JwtService;
import com.best_practices.spring_security_full_project.securityConfigPack.MyUserDetailsService;
import com.best_practices.spring_security_full_project.userPack.UserRepo;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Authentication Controller handling JWT-based authentication operations
 * Provides endpoints for login, token refresh, and logout functionality
 * All endpoints return JWT tokens for stateless authentication
 */
@RestController
@RequiredArgsConstructor
public class AuthController {
    
    // Spring Security authentication manager for validating credentials
    private final AuthenticationManager authManager;
    
    // JWT service for token generation and validation
    private final JwtService jwtService;
    
    // User repository for database operations (if needed)
    private final UserRepo userRepo;
    
    // Service for managing blacklisted tokens during logout
    private final TokenBlacklistService tokenBlacklist;
    
    // Custom user details service for loading user information
    private final MyUserDetailsService userDetailsService;


    /**
     * User login endpoint - authenticates credentials and returns JWT tokens
     * @param req AuthRequest containing username and password
     * @return AuthResponse with access token and refresh token
     * @throws AuthenticationException if credentials are invalid
     */
    @PostMapping("/auth/login")
    public AuthResponse login(@RequestBody AuthRequest req) {
        // Authenticate user credentials using Spring Security
        Authentication auth = authManager.authenticate(
                new UsernamePasswordAuthenticationToken(req.username(), req.password()));
        
        // Extract authenticated user details from authentication object
        UserDetails user = (UserDetails) auth.getPrincipal();
        
        // Return response with both access token (15 min) and refresh token (7 days)
        return new AuthResponse(
                jwtService.generateToken(user, false),  // Access token
                jwtService.generateToken(user, true)    // Refresh token
        );
    }

    /**
     * Token refresh endpoint - generates new access token using refresh token
     * @param req RefreshTokenRequest containing the refresh token
     * @return AuthResponse with new access token and same refresh token
     * @throws ResponseStatusException if refresh token is invalid or blacklisted
     */
    @PostMapping("/auth/refresh")
    public AuthResponse refresh(@RequestBody RefreshTokenRequest req) {
        String token = req.refreshToken();
        
        // Check if refresh token is blacklisted or invalid
        if (tokenBlacklist.isBlacklisted(token) || 
            !jwtService.isTokenValid(token, userDetailsService.loadUserByUsername(jwtService.extractUsername(token))))
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        
        // Load user details using username from refresh token
        UserDetails ud = userDetailsService.loadUserByUsername(jwtService.extractUsername(token));
        
        // Return new access token with same refresh token
        return new AuthResponse(
                jwtService.generateToken(ud, false),    // New access token
                token                                   // Same refresh token
        );
    }

    /**
     * User logout endpoint - blacklists the provided token
     * Adds token to blacklist with remaining TTL to prevent reuse
     * @param req LogoutRequest containing the token to blacklist
     */
    @PostMapping("/auth/logout")
    public void logout(@RequestBody LogoutRequest req) {
        // Parse the token to extract claims and expiration time
        Claims claims = Jwts.parser()
                .verifyWith(jwtService.getKey())        // Verify with secret key
                .build()                                // Build parser
                .parseSignedClaims(req.token())         // Parse the token
                .getPayload();                          // Get claims payload
        
        // Calculate remaining time to live (TTL) for the token
        long ttl = claims.getExpiration().getTime() - System.currentTimeMillis();
        
        // Add token to blacklist with calculated TTL
        // Token will be automatically removed from blacklist when it expires
        tokenBlacklist.blacklist(req.token(), ttl);
    }
}

