package com.security.aes.repository;
import com.security.aes.model.KeyVault;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface KeyVaultRepository extends JpaRepository<KeyVault, Long> {
    Optional<KeyVault> findByActiveTrue();
    Optional<KeyVault> findByVersion(int version);
}