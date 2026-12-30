# JejakLog

Alat command line untuk mendeteksi serangan dari log SSH, web server, dan Windows Security.
Tiap alert diberi severity, ID teknik MITRE ATT&CK, nomor baris bukti, dan saran tindak lanjut.
Hanya memakai pustaka standar Python (3.11+).

## Coba

```
python samples/make_samples.py
python -m jejaklog ssh samples/auth.log
python -m jejaklog web samples/access.log --out laporan.md
python -m jejaklog windows samples/windows.jsonl --json
python -m unittest -v
```

## Aturan

| Aturan | Pemicu | Severity | ATT&CK |
| --- | --- | --- | --- |
| success_after_failures | login berhasil setelah 5+ gagal dari IP yang sama dalam 10 menit | critical | T1078 |
| brute_force | 5+ login gagal dalam 5 menit | medium | T1110.001 |
| password_spray | 5+ nama user berbeda dalam 10 menit | medium | T1110.003 |
| sql_injection, path_traversal, xss | pola di URL (setelah decode dua kali) | high kalau dijawab 200 | T1190 |
| web_scan | 15+ path 404 berbeda dalam 1 menit | low | T1595.003 |
| new_local_admin | akun baru masuk grup admin dalam 1 jam | high | T1136.001 |
| audit_log_cleared | event 1102 | high | T1070.001 |

Format Windows: satu objek JSON per baris dengan `TimeCreated`, `EventID`, `IpAddress`,
`TargetUserName`, `TargetSid`, `MemberSid`. Ekspor asli Windows perlu diubah dulu ke format ini.

## Hasil uji

Lihat [EVALUASI.md](EVALUASI.md).

## Batasan

- Serangan yang pelan (di bawah ambang) lolos
- Serangan dari banyak IP tidak dikorelasikan
- Aturan web hanya melihat URL, bukan body atau header
- Syslog tidak punya tahun, jadi diisi lewat `--year`; log yang melewati pergantian tahun akan salah urut
- File dibaca seluruhnya ke memori
- Baris di atas 8192 karakter dilewati
- Ini alat latihan, bukan pengganti SIEM
