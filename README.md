# Task 4 – File Protection Utility

**Internship:** Workora Cybersecurity Internship  
**Prepared by:** Suraj Pal

## Objective
To develop a file protection utility that securely encrypts and decrypts files using password-based encryption.

## Features
- Password-based file encryption and decryption.
- PBKDF2-HMAC-SHA256 key derivation.
- AES-256-GCM authenticated encryption.
- Random salt and nonce generation.
- Integrity verification to detect modified files.
- Atomic file writing to prevent incomplete output.
- SHA-256 hash verification.
- File information without requiring a password.

## Technologies Used
- Python
- Cryptography Library
- PowerShell
- VS Code

## How to Run

Install dependencies:

```bash
pip install -r requirements.txt
```

Run automated tests:

```bash
python check.py
```

Encrypt a file:

```bash
python protect.py lock data/payroll.csv -p data/passphrase.txt
```

Decrypt a file:

```bash
python protect.py unlock data/payroll.csv.enc -p data/passphrase.txt -o data/payroll-restored.csv
```

View encrypted file information:

```bash
python protect.py info data/payroll.csv.enc
```

## Test Results
- Automated checks: 16/16 passed.
- Correct password: File successfully decrypted.
- Wrong password: Decryption rejected.
- Modified encrypted file: Integrity verification failed.
- SHA-256: Original and restored file hashes matched.

## Screenshots

### Automated Tests
![Automated Tests](screenshots/tests.png)

### Encryption and Decryption
![Encryption and Decryption](screenshots/encryption.png)

### Security Tests
![Security Tests](screenshots/security-tests.png)

## Learning Outcomes
- Learned how password-based encryption works.
- Understood AES-GCM authenticated encryption.
- Learned about file integrity and SHA-256.
- Practiced detecting incorrect passwords and file tampering.
- Improved Python programming and cybersecurity skills.