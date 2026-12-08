package com.security.aes.service;

import com.security.aes.crypto.CryptoManager;
import com.security.aes.model.*;
import com.security.aes.repository.*;
import jakarta.annotation.PostConstruct;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.*;

@Service
public class DataInitializer {

    private final CryptoManager cryptoManager;
    private final KeyVaultRepository keyRepo;
    private final UserRepository userRepo;
    private final StudentRepository studentRepo;
    private final AuditLogRepository logRepo;
    private final BCryptPasswordEncoder passwordEncoder;

    public DataInitializer(CryptoManager cryptoManager, KeyVaultRepository keyRepo,
                           UserRepository userRepo, StudentRepository studentRepo,
                           AuditLogRepository logRepo, BCryptPasswordEncoder passwordEncoder) {
        this.cryptoManager = cryptoManager;
        this.keyRepo = keyRepo;
        this.userRepo = userRepo;
        this.studentRepo = studentRepo;
        this.logRepo = logRepo;
        this.passwordEncoder = passwordEncoder;
    }

    @PostConstruct
    public void init() throws Exception {
        if (keyRepo.count() == 0) {
            String encDekV1 = cryptoManager.generateEncryptedDEK();
            keyRepo.save(new KeyVault(1, encDekV1, true));
        }

        if (userRepo.count() == 0) {
            userRepo.saveAll(List.of(
                new UserAccount("admin", passwordEncoder.encode("admin123"), "ADMIN", "Quản trị viên Bảo mật"),
                new UserAccount("giangvien", passwordEncoder.encode("gv123"), "LECTURER", "TS. Nguyễn Văn Giảng"),
                new UserAccount("daotao", passwordEncoder.encode("dt123"), "STAFF", "Trần Thị Đào Tạo"),
                new UserAccount("sinhvien", passwordEncoder.encode("sv123"), "VIEWER", "Sinh viên Tra cứu")
            ));
        }

        // Migrate: băm BCrypt các mật khẩu plaintext còn sót từ dữ liệu cũ (hash BCrypt luôn bắt đầu bằng "$2")
        for (UserAccount u : userRepo.findAll()) {
            if (!u.getPassword().startsWith("$2")) {
                u.setPassword(passwordEncoder.encode(u.getPassword()));
                userRepo.save(u);
            }
        }

        if (studentRepo.count() == 0) {
            KeyVault activeKey = keyRepo.findByActiveTrue().orElseThrow();
            SecretKey rawDek = cryptoManager.decryptDEK(activeKey.getEncryptedDek());

            String[] ho = {"Nguyễn", "Trần", "Lê", "Phạm", "Hoàng", "Huỳnh", "Phan", "Vũ", "Đặng", "Bùi"};
            String[] dem = {"Văn", "Thị", "Minh", "Hoàng", "Anh", "Đức", "Thanh", "Ngọc", "Quang", "Hải"};
            String[] ten = {"An", "Bình", "Cường", "Dũng", "Giang", "Hương", "Khánh", "Linh", "Nam", "Phúc"};
            String[] lop = {"ATTT-K18A", "ATTT-K18B", "CNTT-K18A", "KTPM-K18C"};

            Random rand = new Random();
            List<Student> batch = new ArrayList<>();
            for (int i = 1; i <= 35; i++) {
                String svId = String.format("SV2026%03d", i);
                String fullName = ho[rand.nextInt(ho.length)] + " " + dem[rand.nextInt(dem.length)] + " " + ten[rand.nextInt(ten.length)];
                String className = lop[rand.nextInt(lop.length)];

                String cccdPlain = "001204" + (100000 + rand.nextInt(900000));
                String phonePlain = "09" + (10000000 + rand.nextInt(90000000));
                String gpaPlain = String.format(Locale.US, "%.2f", 2.10 + (3.98 - 2.10) * rand.nextDouble());

                String cccdEnc = cryptoManager.encryptField(cccdPlain, rawDek, svId);
                String phoneEnc = cryptoManager.encryptField(phonePlain, rawDek, svId);
                String gpaEnc = cryptoManager.encryptField(gpaPlain, rawDek, svId);

                batch.add(new Student(svId, fullName, className, cccdEnc, phoneEnc, gpaEnc, activeKey.getVersion()));
            }
            studentRepo.saveAll(batch);
            logRepo.save(new AuditLog("SYSTEM", "ADMIN", "Khởi tạo DEK v1 và mã hóa AES-GCM 35 sinh viên vào MySQL"));
        }
    }
}