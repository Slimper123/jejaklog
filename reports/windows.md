# Laporan deteksi JejakLog

- File: windows.jsonl
- Baris dibaca: 4
- Baris dikenali: 4
- Alert: 2

| Severity | Aturan | ATT&CK | Subjek | Event | Mulai |
| --- | --- | --- | --- | --- | --- |
| high | new_local_admin | T1136.001 | support_tmp | 2 | 2026-12-30 01:00:10 |
| high | audit_log_cleared | T1070.001 | support_tmp | 1 | 2026-12-30 01:01:00 |

## Tindak lanjut

- **new_local_admin** (support_tmp, baris 1, 2): Konfirmasi pembuatan akun ke admin; nonaktifkan kalau tidak dikenal.
- **audit_log_cleared** (support_tmp, baris 3): Ambil log dari sumber terpusat dan selidiki siapa yang menghapus.
