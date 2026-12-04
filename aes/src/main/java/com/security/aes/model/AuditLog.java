package com.security.aes.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "audit_logs")
public class AuditLog {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String username;
    private String role;

    @Column(length = 255)
    private String action;

    private LocalDateTime timestamp = LocalDateTime.now();

    public AuditLog() {}

    public AuditLog(String username, String role, String action) {
        this.username = username;
        this.role = role;
        this.action = action;
    }

    public String getDisplayText() {
        return String.format("[%s] %s (%s): %s", timestamp.toString().replace("T", " ").substring(0, 19), username, role, action);
    }
}