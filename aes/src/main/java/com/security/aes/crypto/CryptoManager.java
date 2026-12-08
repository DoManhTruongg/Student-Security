package com.security.aes.crypto;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

@Component
public class CryptoManager {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;      // 96-bit Nonce chuẩn NIST
    private static final int GCM_TAG_LENGTH = 128;    // 128-bit Authentication Tag

    private final SecretKey masterKey;
    private final SecureRandom secureRandom = new SecureRandom();

    public CryptoManager(@Value("${security.master-key}") String masterKeyBase64) {
        byte[] decodedKey = Base64.getDecoder().decode(masterKeyBase64);
        if (decodedKey.length != 32) {
            throw new IllegalArgumentException("Master Key phải đủ 256-bit (32 bytes)!");
        }
        this.masterKey = new SecretKeySpec(decodedKey, "AES");
    }

    public String generateEncryptedDEK() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256, secureRandom);
        SecretKey rawDek = keyGen.generateKey();

        byte[] iv = new byte[GCM_IV_LENGTH];
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        byte[] encryptedDek = cipher.doFinal(rawDek.getEncoded());

        ByteBuffer buffer = ByteBuffer.allocate(iv.length + encryptedDek.length);
        buffer.put(iv);
        buffer.put(encryptedDek);
        return Base64.getEncoder().encodeToString(buffer.array());
    }

    public SecretKey decryptDEK(String encryptedDekBase64) throws Exception {
        byte[] combined = Base64.getDecoder().decode(encryptedDekBase64);
        ByteBuffer buffer = ByteBuffer.wrap(combined);

        byte[] iv = new byte[GCM_IV_LENGTH];
        buffer.get(iv);
        byte[] ciphertext = new byte[buffer.remaining()];
        buffer.get(ciphertext);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        byte[] rawDekBytes = cipher.doFinal(ciphertext);

        return new SecretKeySpec(rawDekBytes, "AES");
    }

    public String encryptField(String plaintext, SecretKey dek, String aad) throws Exception {
        if (plaintext == null || plaintext.isEmpty()) return "";

        byte[] iv = new byte[GCM_IV_LENGTH];
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, dek, new GCMParameterSpec(GCM_TAG_LENGTH, iv));

        if (aad != null && !aad.isEmpty()) {
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        }

        byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

        ByteBuffer buffer = ByteBuffer.allocate(iv.length + ciphertext.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        return Base64.getEncoder().encodeToString(buffer.array());
    }

    // Dùng để hiển thị: lỗi giải mã trả về chuỗi cảnh báo thay vì làm hỏng trang.
    public String decryptField(String ciphertextBase64, SecretKey dek, String aad) {
        try {
            return decryptFieldStrict(ciphertextBase64, dek, aad);
        } catch (Exception e) {
            return "[LỖI TOÀN VẸN DỮ LIỆU / SAI KHÓA]";
        }
    }

    // Dùng khi xoay khóa: lỗi giải mã phải ném exception để rollback, không được mã hóa đè chuỗi cảnh báo lên dữ liệu thật.
    public String decryptFieldStrict(String ciphertextBase64, SecretKey dek, String aad) {
        if (ciphertextBase64 == null || ciphertextBase64.isEmpty()) return "";
        try {
            byte[] combined = Base64.getDecoder().decode(ciphertextBase64);
            ByteBuffer buffer = ByteBuffer.wrap(combined);

            byte[] iv = new byte[GCM_IV_LENGTH];
            buffer.get(iv);
            byte[] ciphertext = new byte[buffer.remaining()];
            buffer.get(ciphertext);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, dek, new GCMParameterSpec(GCM_TAG_LENGTH, iv));

            if (aad != null && !aad.isEmpty()) {
                cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            }

            byte[] plainBytes = cipher.doFinal(ciphertext);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Giải mã thất bại (sai khóa hoặc dữ liệu bị sửa đổi)", e);
        }
    }
}