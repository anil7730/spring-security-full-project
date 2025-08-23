package com.best_practices.spring_security_full_project.jwtConfigs;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import javax.crypto.SecretKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.function.Function;

/**
 * JWT Service for handling JSON Web Token operations
 * Provides functionality for token generation, validation, and claim extraction
 * Supports both access tokens (short-lived) and refresh tokens (long-lived)
 */
@Service
public class JwtService {

    // JWT secret key loaded from application.properties - used for signing and verifying tokens
    @Value("${jwt.secret}")
    private String jwtSecret;

    // Access token expiration time - 15 minutes for security
    private final Duration accessMillis = Duration.ofMinutes(15);
    
    // Refresh token expiration time - 7 days for user convenience
    private final Duration refreshMillis = Duration.ofDays(7);

    /**
     * Generates a JWT token for the given user
     * @param user UserDetails object containing user information and authorities
     * @param isRefresh boolean flag to determine if this is a refresh token or access token
     * @return String JWT token
     */
    public String generateToken(UserDetails user, boolean isRefresh) {
        // Set expiration time based on token type
        Duration exp = isRefresh ? refreshMillis : accessMillis;
        
        // Build and return the JWT token
        return Jwts.builder()
                .subject(user.getUsername())                    // Set username as subject
                .claim("roles", user.getAuthorities().stream()  // Add user roles as custom claim
                        .map(GrantedAuthority::getAuthority).toList())
                .claim("tokenType", isRefresh ? "refresh" : "access") // Add token type for security
                .issuedAt(new Date())                           // Set token creation time
                .expiration(Date.from(Instant.now().plus(exp))) // Set expiration time
                .signWith(getKey())                             // Sign with secret key
                .compact();                                     // Convert to string
    }

    /**
     * Creates and returns the secret key for JWT signing and verification
     * Decodes the base64 encoded secret from application.properties
     * @return SecretKey object for HMAC SHA algorithm
     */
    public SecretKey getKey(){
        // Decode the base64 encoded secret key from properties
        byte[] keyBytes = Decoders.BASE64.decode(jwtSecret);
        // Create HMAC SHA key for JWT operations
        return Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Extracts the username from JWT token
     * @param token JWT token string
     * @return String username from token subject
     */
    public String extractUsername(String token) {
        // Extract subject claim which contains the username
        return extractClaim(token, Claims::getSubject);
    }

    /**
     * Generic method to extract any claim from JWT token
     * @param token JWT token string
     * @param claimsResolver Function to resolve specific claim
     * @return T generic type based on claim resolver
     */
    private <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        // Get all claims from token
        final Claims claims = extractAllClaims(token);
        // Apply the resolver function to get specific claim
        return claimsResolver.apply(claims);
    }

    /**
     * Extracts all claims from JWT token
     * @param token JWT token string
     * @return Claims object containing all token claims
     */
    private Claims extractAllClaims(String token) {
        // Parse and verify the JWT token using secret key
        return Jwts.parser()
                .verifyWith(getKey())           // Verify signature with secret key
                .build()                        // Build the parser
                .parseSignedClaims(token)       // Parse the signed token
                .getPayload();                  // Get the claims payload
    }

    /**
     * Validates if the token is valid for the given user
     * Checks both username match and token expiration
     * @param token JWT token string
     * @param userDetails UserDetails object to validate against
     * @return boolean true if token is valid
     */
    public boolean isTokenValid(String token, UserDetails userDetails) {
        // Check if username matches and token is not expired
        return extractUsername(token).equals(userDetails.getUsername())
                && !isTokenExpired(token);
    }

    /**
     * Checks if the JWT token has expired
     * @param token JWT token string
     * @return boolean true if token is expired
     */
    private boolean isTokenExpired(String token) {
        // Compare expiration date with current date
        return extractExpiration(token).before(new Date());
    }

    /**
     * Extracts the expiration date from JWT token
     * @param token JWT token string
     * @return Date expiration date of the token
     */
    private Date extractExpiration(String token) {
        // Extract expiration claim from token
        return extractClaim(token, Claims::getExpiration);
    }

    /**
     * Validates if the token is an access token (not refresh token)
     * Security check to prevent refresh tokens from being used for API access
     * @param token JWT token string
     * @return boolean true if token is access type
     */
    public boolean isAccessToken(String token) {
        // Extract tokenType claim and check if it's "access"
        String tokenType = extractClaim(token, claims -> claims.get("tokenType", String.class));
        return "access".equals(tokenType);
    }
}
