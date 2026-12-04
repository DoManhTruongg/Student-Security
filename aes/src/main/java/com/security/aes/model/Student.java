package com.security.aes.model;

import jakarta.persistence.*;

@Entity
@Table(name = "students")
public class Student {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "student_id", unique = true, nullable = false, length = 20)
    private String studentId;

    @Column(name = "full_name", nullable = false, length = 100)
    private String fullName;

    @Column(name = "class_name", nullable = false, length = 50)
    private String className;

    @Column(name = "cccd_enc", nullable = false, length = 255)
    private String cccdEnc;

    @Column(name = "phone_enc", nullable = false, length = 255)
    private String phoneEnc;

    @Column(name = "gpa_enc", nullable = false, length = 255)
    private String gpaEnc;

    @Column(name = "key_version", nullable = false)
    private int keyVersion;

    public Student() {}

    public Student(String studentId, String fullName, String className,
                   String cccdEnc, String phoneEnc, String gpaEnc, int keyVersion) {
        this.studentId = studentId;
        this.fullName = fullName;
        this.className = className;
        this.cccdEnc = cccdEnc;
        this.phoneEnc = phoneEnc;
        this.gpaEnc = gpaEnc;
        this.keyVersion = keyVersion;
    }

    public Long getId() { return id; }
    public String getStudentId() { return studentId; }
    public String getFullName() { return fullName; }
    public void setFullName(String fullName) { this.fullName = fullName; }
    public String getClassName() { return className; }
    public void setClassName(String className) { this.className = className; }
    public String getCccdEnc() { return cccdEnc; }
    public void setCccdEnc(String cccdEnc) { this.cccdEnc = cccdEnc; }
    public String getPhoneEnc() { return phoneEnc; }
    public void setPhoneEnc(String phoneEnc) { this.phoneEnc = phoneEnc; }
    public String getGpaEnc() { return gpaEnc; }
    public void setGpaEnc(String gpaEnc) { this.gpaEnc = gpaEnc; }
    public int getKeyVersion() { return keyVersion; }
    public void setKeyVersion(int keyVersion) { this.keyVersion = keyVersion; }
}