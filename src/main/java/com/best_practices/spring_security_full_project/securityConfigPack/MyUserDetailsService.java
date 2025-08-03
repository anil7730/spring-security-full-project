package com.best_practices.spring_security_full_project.securityConfigPack;

import com.best_practices.spring_security_full_project.userPack.UserRepo;
import com.best_practices.spring_security_full_project.userPack.Users;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.util.NoSuchElementException;

@Configuration
@RequiredArgsConstructor
public class MyUserDetailsService implements UserDetailsService {
    private final UserRepo userRepo;
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        Users users = userRepo.findByUserName(username).orElseThrow(()->new NoSuchElementException("User not found"));

        return new UserPrinciples(users);
    }
}
