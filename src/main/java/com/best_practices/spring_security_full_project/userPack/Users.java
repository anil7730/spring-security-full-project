package com.best_practices.spring_security_full_project.userPack;

import jakarta.persistence.Entity;
import lombok.Data;

@Entity
@Data
public class Users {
    private Integer id;
    private String userName;
    private String password;
}
