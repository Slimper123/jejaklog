# Laporan deteksi JejakLog

- File: access.log
- Baris dibaca: 30
- Baris dikenali: 30
- Alert: 4

| Severity | Aturan | ATT&CK | Subjek | Event | Mulai |
| --- | --- | --- | --- | --- | --- |
| high | sql_injection | T1190 | 203.0.113.9 | 1 | 2026-12-30 01:00:01 |
| medium | path_traversal | T1190 | 203.0.113.9 | 1 | 2026-12-30 01:00:02 |
| medium | xss | T1190 | 198.51.100.20 | 1 | 2026-12-30 01:00:03 |
| low | web_scan | T1595.003 | 198.51.100.99 | 25 | 2026-12-30 01:00:10 |

## Tindak lanjut

- **sql_injection** (203.0.113.9, baris 1): Server menjawab 200: periksa apakah serangan berhasil.
- **path_traversal** (203.0.113.9, baris 2): Request ditolak atau gagal; pantau IP dan pastikan input divalidasi.
- **xss** (198.51.100.20, baris 3): Request ditolak atau gagal; pantau IP dan pastikan input divalidasi.
- **web_scan** (198.51.100.99, baris 4, 5, 6, 7, 8): Batasi laju request per IP.
