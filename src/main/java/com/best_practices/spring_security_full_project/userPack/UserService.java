package com.best_practices.spring_security_full_project.userPack;

import com.best_practices.spring_security_full_project.jwtConfigs.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class UserService {
    private final UserRepo userRepo;
    private final JwtService jwtService;
    private AuthenticationManager authenticationManager;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();
    public Users registerUser(Users user){
        Users user1 = new Users();
        user1.setUserName(user.getUserName());
        user1.setPassword(passwordEncoder.encode(user.getPassword()));
        return userRepo.save(user1);
    }
    public String verifyUser(Users users){
        Authentication authentication =
                authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(users.getUserName(),users.getPassword()));
        if(authentication.isAuthenticated()){
            return jwtService.generateToken(users.getUserName());
        }
        return "failed";
    }
}
