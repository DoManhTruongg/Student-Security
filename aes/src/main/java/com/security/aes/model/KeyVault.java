package com.security.aes.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "key_vault")
public class KeyVault {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "key_version", unique = true, nullable = false)
    private int version;

    @Column(name = "encrypted_dek", nullable = false, length = 255)
    private String encryptedDek;

    @Column(name = "is_active", nullable = false)
    private boolean active;

    @Column(name = "created_at")
    private LocalDateTime createdAt = LocalDateTime.now();

    public KeyVault() {}

    public KeyVault(int version, String encryptedDek, boolean active) {
        this.version = version;
        this.encryptedDek = encryptedDek;
        this.active = active;
    }

    public int getVersion() { return version; }
    public String getEncryptedDek() { return encryptedDek; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
}