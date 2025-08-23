package com.best_practices.spring_security_full_project.userPack;

import com.best_practices.spring_security_full_project.jwtConfigs.JwtService;
import com.best_practices.spring_security_full_project.securityConfigPack.SecurityConfig;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class UserService {
    private final UserRepo userRepo;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
//    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();
    private final SecurityConfig securityConfig;
    public UserDto registerUser(UserDto userDto){
        Users user = new Users();
        user.setUserName(userDto.userName());
        user.setPassword(securityConfig.passwordEncoder().encode(userDto.password()));
        user.setRoles(userDto.roles());
        Users users= userRepo.save(user);
//        return new UserDto(users.getId(),users.getUserName());
        return new UserDto(users);
    }
    public String verifyUser(Users users){
        Authentication authentication =
                authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(users.getUserName(),users.getPassword()));
        if(authentication.isAuthenticated()){
            UserDetails userDetails = (UserDetails) authentication.getPrincipal();
            return jwtService.generateToken(userDetails, false);
        }
        return "failed";
    }
}
