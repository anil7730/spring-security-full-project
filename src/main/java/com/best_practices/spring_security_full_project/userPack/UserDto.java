package com.best_practices.spring_security_full_project.userPack;

import java.util.Set;

public record UserDto(Long id, String userName, String password, Set<Role> roles) {
    public UserDto(Users user){
        this(user.getId(), user.getUserName(), user.getPassword(),user.getRoles());
    }



//    public UserDto(Long id, String userName) {
//
//    }
}
