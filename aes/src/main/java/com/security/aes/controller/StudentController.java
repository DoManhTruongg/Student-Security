package com.security.aes.controller;

import com.security.aes.crypto.CryptoManager;
import com.security.aes.model.*;
import com.security.aes.repository.*;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import javax.crypto.SecretKey;
import java.util.*;

@Controller
public class StudentController {

    private final CryptoManager cryptoManager;
    private final KeyVaultRepository keyRepo;
    private final UserRepository userRepo;
    private final StudentRepository studentRepo;
    private final AuditLogRepository logRepo;
    private final BCryptPasswordEncoder passwordEncoder;

    public StudentController(CryptoManager cryptoManager, KeyVaultRepository keyRepo,
                             UserRepository userRepo, StudentRepository studentRepo,
                             AuditLogRepository logRepo, BCryptPasswordEncoder passwordEncoder) {
        this.cryptoManager = cryptoManager;
        this.keyRepo = keyRepo;
        this.userRepo = userRepo;
        this.studentRepo = studentRepo;
        this.logRepo = logRepo;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/")
    public String index(@RequestParam(defaultValue = "false") boolean viewRaw, HttpSession session, Model model) throws Exception {
        UserAccount user = (UserAccount) session.getAttribute("user");
        if (user == null) {
            model.addAttribute("loginMode", true);
            return "index";
        }

        String role = user.getRole();
        Map<Integer, SecretKey> dekCache = new HashMap<>();
        for (KeyVault kv : keyRepo.findAll()) {
            dekCache.put(kv.getVersion(), cryptoManager.decryptDEK(kv.getEncryptedDek()));
        }

        var displayList = new ArrayList<java.util.Map<String, Object>>();
        for (Student sv : studentRepo.findAll()) {
            Map<String, Object> row = new HashMap<>();
            row.put("studentId", sv.getStudentId());
            row.put("fullName", sv.getFullName());
            row.put("className", sv.getClassName());
            row.put("keyVersion", sv.getKeyVersion());

            SecretKey dek = dekCache.get(sv.getKeyVersion());
            String aad = sv.getStudentId();

            if (viewRaw && "ADMIN".equals(role)) {
                row.put("cccd", sv.getCccdEnc().substring(0, 26) + "...");
                row.put("phone", sv.getPhoneEnc().substring(0, 26) + "...");
                row.put("gpa", sv.getGpaEnc().substring(0, 26) + "...");
            } else {
                switch (role) {
                    case "ADMIN" -> {
                        row.put("cccd", cryptoManager.decryptField(sv.getCccdEnc(), dek, aad));
                        row.put("phone", cryptoManager.decryptField(sv.getPhoneEnc(), dek, aad));
                        row.put("gpa", cryptoManager.decryptField(sv.getGpaEnc(), dek, aad));
                    }
                    case "LECTURER" -> {
                        row.put("cccd", "•••••••••••• (Bị khóa quyền)");
                        row.put("phone", "•••••••••• (Bị khóa quyền)");
                        row.put("gpa", cryptoManager.decryptField(sv.getGpaEnc(), dek, aad));
                    }
                    case "STAFF" -> {
                        row.put("cccd", cryptoManager.decryptField(sv.getCccdEnc(), dek, aad));
                        row.put("phone", cryptoManager.decryptField(sv.getPhoneEnc(), dek, aad));
                        row.put("gpa", "•••• (Bị khóa quyền)");
                    }
                    default -> {
                        row.put("cccd", "[MÃ HÓA AES-GCM]");
                        row.put("phone", "[MÃ HÓA AES-GCM]");
                        row.put("gpa", "[MÃ HÓA AES-GCM]");
                    }
                }
            }
            displayList.add(row);
        }

        List<String> logs = logRepo.findTop10ByOrderByIdDesc().stream().map(AuditLog::getDisplayText).toList();

        model.addAttribute("loginMode", false);
        model.addAttribute("user", user);
        model.addAttribute("students", displayList);
        model.addAttribute("activeKey", keyRepo.findByActiveTrue().orElseThrow());
        model.addAttribute("viewRaw", viewRaw);
        model.addAttribute("logs", logs);
        return "index";
    }

    @PostMapping("/login")
    public String login(@RequestParam String username, @RequestParam String password, HttpSession session, Model model) {
        Optional<UserAccount> acc = userRepo.findById(username);
        if (acc.isPresent() && passwordEncoder.matches(password, acc.get().getPassword())) {
            session.setAttribute("user", acc.get());
            logRepo.save(new AuditLog(acc.get().getUsername(), acc.get().getRole(), "Đăng nhập hệ thống"));
            return "redirect:/";
        }
        model.addAttribute("loginMode", true);
        model.addAttribute("error", "Sai tài khoản hoặc mật khẩu!");
        return "index";
    }

    @GetMapping("/logout")
    public String logout(HttpSession session) {
        UserAccount user = (UserAccount) session.getAttribute("user");
        if (user != null) logRepo.save(new AuditLog(user.getUsername(), user.getRole(), "Đăng xuất"));
        session.invalidate();
        return "redirect:/";
    }

    @PostMapping("/add-student")
    public String addStudent(@RequestParam String studentId, @RequestParam String fullName,
                             @RequestParam String className, @RequestParam String cccd,
                             @RequestParam String phone, @RequestParam String gpa, HttpSession session) throws Exception {
        UserAccount user = (UserAccount) session.getAttribute("user");
        if (user == null || (!"ADMIN".equals(user.getRole()) && !"STAFF".equals(user.getRole()))) {
            return "redirect:/";
        }

        KeyVault activeKey = keyRepo.findByActiveTrue().orElseThrow();
        SecretKey rawDek = cryptoManager.decryptDEK(activeKey.getEncryptedDek());

        String cccdEnc = cryptoManager.encryptField(cccd, rawDek, studentId);
        String phoneEnc = cryptoManager.encryptField(phone, rawDek, studentId);
        String gpaEnc = cryptoManager.encryptField(gpa, rawDek, studentId);

        studentRepo.save(new Student(studentId, fullName, className, cccdEnc, phoneEnc, gpaEnc, activeKey.getVersion()));
        logRepo.save(new AuditLog(user.getUsername(), user.getRole(), "Thêm & mã hóa AES-GCM sinh viên " + studentId));
        return "redirect:/";
    }
    @PostMapping("/edit-student")
    public String editStudent(@RequestParam String studentId,
                              @RequestParam(required = false) String fullName,
                              @RequestParam(required = false) String className,
                              @RequestParam(required = false) String cccd,
                              @RequestParam(required = false) String phone,
                              @RequestParam(required = false) String gpa,
                              HttpSession session) throws Exception {
        UserAccount user = (UserAccount) session.getAttribute("user");
        if (user == null || "VIEWER".equals(user.getRole())) {
            return "redirect:/";
        }

        Optional<Student> optSv = studentRepo.findAll().stream()
                .filter(s -> s.getStudentId().equals(studentId))
                .findFirst();

        if (optSv.isPresent()) {
            Student sv = optSv.get();
            String role = user.getRole();

            // Lấy khóa DEK đúng phiên bản của bản ghi sinh viên này để tái mã hóa
            KeyVault kv = keyRepo.findByVersion(sv.getKeyVersion()).orElseThrow();
            SecretKey rawDek = cryptoManager.decryptDEK(kv.getEncryptedDek());
            String aad = sv.getStudentId();

            // 1. ADMIN & STAFF được sửa thông tin cơ bản, CCCD, SĐT
            if ("ADMIN".equals(role) || "STAFF".equals(role)) {
                if (fullName != null && !fullName.isBlank()) sv.setFullName(fullName.trim());
                if (className != null && !className.isBlank()) sv.setClassName(className.trim());
                if (cccd != null && !cccd.isBlank()) {
                    sv.setCccdEnc(cryptoManager.encryptField(cccd.trim(), rawDek, aad));
                }
                if (phone != null && !phone.isBlank()) {
                    sv.setPhoneEnc(cryptoManager.encryptField(phone.trim(), rawDek, aad));
                }
            }

            // 2. Chỉ ADMIN & LECTURER được sửa điểm GPA
            if ("ADMIN".equals(role) || "LECTURER".equals(role)) {
                if (gpa != null && !gpa.isBlank()) {
                    sv.setGpaEnc(cryptoManager.encryptField(gpa.trim(), rawDek, aad));
                }
            }

            studentRepo.save(sv);
            logRepo.save(new AuditLog(user.getUsername(), role, "Cập nhật & tái mã hóa AES-GCM sinh viên " + studentId));
        }
        return "redirect:/";
    }

    @PostMapping("/delete-student")
    public String deleteStudent(@RequestParam String studentId, HttpSession session) {
        UserAccount user = (UserAccount) session.getAttribute("user");
        // Chỉ ADMIN mới có quyền xóa sinh viên
        if (user == null || !"ADMIN".equals(user.getRole())) {
            return "redirect:/";
        }

        studentRepo.findAll().stream()
                .filter(s -> s.getStudentId().equals(studentId))
                .findFirst()
                .ifPresent(sv -> {
                    studentRepo.delete(sv);
                    logRepo.save(new AuditLog(user.getUsername(), "ADMIN", "Đã xóa sinh viên " + studentId + " khỏi MySQL"));
                });

        return "redirect:/";
    }

    @PostMapping("/rotate-key")
    @Transactional(rollbackFor = Exception.class)
    public String rotateKey(HttpSession session) throws Exception {
        UserAccount user = (UserAccount) session.getAttribute("user");
        if (user == null || !"ADMIN".equals(user.getRole())) {
            return "redirect:/";
        }

        KeyVault oldKey = keyRepo.findByActiveTrue().orElseThrow();
        int newVersion = oldKey.getVersion() + 1;

        String newEncDek = cryptoManager.generateEncryptedDEK();
        SecretKey newRawDek = cryptoManager.decryptDEK(newEncDek);

        oldKey.setActive(false);
        keyRepo.save(oldKey);
        keyRepo.save(new KeyVault(newVersion, newEncDek, true));

        List<Student> allStudents = studentRepo.findAll();
        for (Student sv : allStudents) {
            KeyVault kv = keyRepo.findByVersion(sv.getKeyVersion()).orElseThrow();
            SecretKey oldRawDek = cryptoManager.decryptDEK(kv.getEncryptedDek());
            String aad = sv.getStudentId();

            String cccdPlain = cryptoManager.decryptFieldStrict(sv.getCccdEnc(), oldRawDek, aad);
            String phonePlain = cryptoManager.decryptFieldStrict(sv.getPhoneEnc(), oldRawDek, aad);
            String gpaPlain = cryptoManager.decryptFieldStrict(sv.getGpaEnc(), oldRawDek, aad);

            sv.setCccdEnc(cryptoManager.encryptField(cccdPlain, newRawDek, aad));
            sv.setPhoneEnc(cryptoManager.encryptField(phonePlain, newRawDek, aad));
            sv.setGpaEnc(cryptoManager.encryptField(gpaPlain, newRawDek, aad));
            sv.setKeyVersion(newVersion);
        }
        studentRepo.saveAll(allStudents);

        logRepo.save(new AuditLog(user.getUsername(), "ADMIN", "Xoay vòng khóa sang Version " + newVersion + " trong MySQL"));
        return "redirect:/";
    }
}