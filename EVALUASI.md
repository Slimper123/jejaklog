# Evaluasi JejakLog

## Data nyata

`OpenSSH_2k.log` dari [loghub](https://github.com/logpai/loghub) (2.000 baris, untuk riset dan akademik; datanya tidak disertakan di repo).

```
git clone --depth 1 https://github.com/logpai/loghub
python -m jejaklog ssh loghub/OpenSSH/OpenSSH_2k.log --year 2017
```

- 23 IP punya login gagal; 11 di antaranya mencapai 5 kali dalam 5 menit
- JejakLog memberi 11 alert brute_force, sama dengan hitungan skrip terpisah
- 4 dari IP tersebut juga memicu password_spray
- Tidak ada success_after_failures

Ini memeriksa konsistensi aturan brute force, bukan akurasi: data tidak punya label serangan.

Sitasi: Jieming Zhu dkk., "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics", ISSRE 2023.

## Data sintetis

`samples/` dibuat sendiri (serangan dicampur trafik normal), jadi hanya membuktikan aturan bekerja sesuai rancangan.

## False positive yang ditemukan lalu diperbaiki

Pencarian biasa `student union selection` terdeteksi sebagai SQL injection karena pola `union select`
cocok dengan awal kata `selection`. Perbaikan: batas kata (`\b`) setelah `select`, ditambah tes regresi.
