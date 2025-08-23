package com.best_practices.spring_security_full_project.jwtConfigs;

import com.best_practices.spring_security_full_project.securityConfigPack.MyUserDetailsService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationContext;
import org.springframework.stereotype.Component;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * JWT Authentication Filter that runs once per request
 * Intercepts HTTP requests to validate JWT tokens and set authentication context
 * Extends OncePerRequestFilter to ensure it runs only once per request
 */
@Component
@RequiredArgsConstructor
public class JwtFilter extends OncePerRequestFilter {
    
    // Service for JWT operations (validation, extraction, etc.)
    private final JwtService jwtService;
    
    // Spring application context to get beans dynamically
    private final ApplicationContext context;
    
    /**
     * Main filter method that processes each HTTP request
     * Extracts JWT token from Authorization header and validates it
     * Sets authentication context if token is valid
     * 
     * @param request HTTP request object
     * @param response HTTP response object  
     * @param filterChain Chain of filters to continue processing
     * @throws ServletException if servlet error occurs
     * @throws IOException if I/O error occurs
     */
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        
        // Extract Authorization header from request
        String authHeader = request.getHeader("Authorization");
        
        // Initialize token and username variables
        String token = "";
        String userName = null;
        
        // Check if Authorization header exists and starts with "Bearer "
        if(authHeader != null && authHeader.startsWith("Bearer ")) {
            // Extract token by removing "Bearer " prefix (7 characters)
            token = authHeader.substring(7);
            
            // Extract username from the JWT token
            userName = jwtService.extractUsername(token);
        }
        
        // Proceed with authentication if username exists and no authentication is set
        if(userName != null && SecurityContextHolder.getContext().getAuthentication() == null){
            
            // Security check: Only allow access tokens for authentication, not refresh tokens
            // This prevents refresh tokens from being misused for API access
            if(!jwtService.isAccessToken(token)) {
                // If it's a refresh token, skip authentication and continue filter chain
                filterChain.doFilter(request, response);
                return;
            }
            
            // Load user details from database using the extracted username
            UserDetails userDetails = context.getBean(MyUserDetailsService.class).loadUserByUsername(userName);
            
            // Validate the token against the user details
            if(jwtService.isTokenValid(token, userDetails)){
                
                // Create authentication token with user details and authorities
                UsernamePasswordAuthenticationToken authToken = 
                    new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
                
                // Set additional details from the request (IP, session info, etc.)
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                
                // Set the authentication in Spring Security context
                // This makes the user authenticated for this request
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }
        
        // Continue with the filter chain (proceed to next filter or controller)
        filterChain.doFilter(request, response);
    }
}
