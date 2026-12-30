# Laporan deteksi JejakLog

- File: auth.log
- Baris dibaca: 17
- Baris dikenali: 17
- Alert: 4

| Severity | Aturan | ATT&CK | Subjek | Event | Mulai |
| --- | --- | --- | --- | --- | --- |
| critical | success_after_failures | T1078 | 203.0.113.5 | 9 | 2026-12-30 01:00:00 |
| medium | brute_force | T1110.001 | 203.0.113.5 | 8 | 2026-12-30 01:00:00 |
| medium | brute_force | T1110.001 | 198.51.100.7 | 6 | 2026-12-30 01:05:00 |
| medium | password_spray | T1110.003 | 198.51.100.7 | 6 | 2026-12-30 01:05:00 |

## Tindak lanjut

- **success_after_failures** (203.0.113.5, baris 1, 2, 3, 4, 5): Anggap akun root bocor: putus sesi, ganti kredensial, periksa aktivitas setelah login.
- **brute_force** (203.0.113.5, baris 1, 2, 3, 4, 5): Blokir IP sementara, pakai fail2ban, matikan login password.
- **brute_force** (198.51.100.7, baris 10, 11, 12, 13, 14): Blokir IP sementara, pakai fail2ban, matikan login password.
- **password_spray** (198.51.100.7, baris 10, 11, 12, 13, 14): Cek akun yang disasar, wajibkan MFA.
