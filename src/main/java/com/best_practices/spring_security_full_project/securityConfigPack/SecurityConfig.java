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

@Configuration
//overriding the default spring security using @EnableWebSecurity and SecurityFilterChain Bean
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {
    private final UserDetailsService userDetailsService;
    private final JwtFilter jwtFilter;
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                // disable csrf for generating stateless tokens
                .csrf(AbstractHttpConfigurer::disable)
                .cors(Customizer.withDefaults())
                //for authenticating the request if we are not specify this authentication is skipped
                .authorizeHttpRequests(request->request
                        .requestMatchers("/register","/login").permitAll()
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll() // optional
                        .anyRequest().authenticated())
                //enabling the default form login page
//                .formLogin(Customizer.withDefaults())
                .userDetailsService(userDetailsService)
                //without this if we try to hit on postman it gets html form with this we get response
//                .httpBasic(Customizer.withDefaults())
                // it will generate new session every time after applying this comment formLogin method
                .sessionManagement(session->session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(List.of("*")); // ⚠️ Use specific domains in production
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("*"));
        config.setAllowCredentials(true);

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
