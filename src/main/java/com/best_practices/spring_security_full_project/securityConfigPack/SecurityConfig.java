package com.best_practices.spring_security_full_project.securityConfigPack;

import com.best_practices.spring_security_full_project.jwtConfigs.JwtFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * Spring Security Configuration Class
 * Configures JWT-based authentication, CORS, session management, and security filters
 * Overrides default Spring Security configuration for stateless authentication
 */
@Configuration
@EnableWebSecurity  // Enables Spring Security web security features
@RequiredArgsConstructor
public class SecurityConfig {
    
    // Custom user details service for loading user information from database
    private final UserDetailsService userDetailsService;
    
    // JWT filter for processing authentication tokens on each request
    private final JwtFilter jwtFilter;
    /**
     * Main security filter chain configuration
     * Configures authentication, authorization, CORS, CSRF, and session management
     * @param http HttpSecurity object for configuration
     * @return SecurityFilterChain configured security filter chain
     * @throws Exception if configuration fails
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                // Disable CSRF protection for stateless JWT authentication
                // CSRF is not needed for JWT as tokens are not stored in cookies
                .csrf(AbstractHttpConfigurer::disable)
                
                // Enable CORS with default configuration (uses corsConfigurationSource bean)
                .cors(Customizer.withDefaults())
                
                // Configure URL-based authorization rules
                .authorizeHttpRequests(request->request
                        // Allow public access to registration and login endpoints
                        .requestMatchers("/register","/login","/auth/login").permitAll()
                        // Allow all OPTIONS requests for CORS preflight
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                        // All other requests require authentication
                        .anyRequest().authenticated())
                
                // Set custom user details service for loading user information
                .userDetailsService(userDetailsService)
                
                // Configure stateless session management (no server-side sessions)
                // Each request must contain authentication information (JWT token)
                .sessionManagement(session->session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                
                // Add JWT filter before Spring Security's default authentication filter
                // This ensures JWT tokens are processed before standard authentication
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
                
                // Build and return the configured security filter chain
                .build();
    }

    /**
     * Password encoder bean for hashing passwords
     * Uses BCrypt with strength 12 for secure password hashing
     * @return PasswordEncoder BCrypt password encoder
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        // BCrypt with strength 12 provides good security vs performance balance
        return new BCryptPasswordEncoder(12);
    }
    
    /**
     * Authentication manager bean for handling authentication requests
     * Used by AuthController for validating user credentials
     * @param configuration AuthenticationConfiguration from Spring Security
     * @return AuthenticationManager configured authentication manager
     * @throws Exception if configuration fails
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        // Return the default authentication manager from Spring Security
        return configuration.getAuthenticationManager();
    }
    
    /**
     * CORS configuration source for handling cross-origin requests
     * Configures allowed origins, methods, headers, and credentials
     * @return CorsConfigurationSource configured CORS settings
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        
        // Set allowed origins - specify exact domains for security
        // Replace with your actual frontend domains in production
        config.setAllowedOrigins(List.of("http://localhost:3000", "http://localhost:8080", "https://yourdomain.com"));
        
        // Set allowed HTTP methods for CORS requests
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        
        // Set allowed headers - limited to essential headers for security
        config.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-Requested-With"));
        
        // Allow credentials (cookies, authorization headers) to be sent
        config.setAllowCredentials(true);
        
        // Cache preflight requests for 1 hour to improve performance
        config.setMaxAge(3600L);

        // Apply CORS configuration to all endpoints
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }

//    @Bean
    // for checking the username and password dynamically not from application.properties
//    public UserDetailsService userDetailsService(){
//        UserDetails user1 = User
//                //don't use in production testing purpose only
//                .withDefaultPasswordEncoder()
//                .username("Anil")
//                .password("1234")
//                .roles("USER")
//                .build();
//        UserDetails user2 = User
//                .withDefaultPasswordEncoder()
//                .username("Anitha")
//                .password("1234")
//                .roles("USER")
//                .build();
//        return new InMemoryUserDetailsManager(user1,user2);
//    }

//    @Bean
//    public AuthenticationProvider authenticationProvider(){
//        DaoAuthenticationProvider authenticationProvider = new DaoAuthenticationProvider();
//        authenticationProvider.setPasswordEncoder(new BCryptPasswordEncoder(12));
//        authenticationProvider.setUserDetailsService(userDetailsService);
//        return  authenticationProvider;
//
//    }


}
