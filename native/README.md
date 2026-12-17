# native

Library native `libbkcrack.so` untuk Android. Dipanggil dari Java lewat `com.bkcrack.lib.BkCrack`.

## Isi

| Path | Fungsi |
|---|---|
| `include/bkcrack_api.h` | API C (ABI) yang dipakai JNI |
| `src/api.cpp` | Implementasi API: cari kunci, brute force, password dari kunci, dekripsi |
| `src/brute.cpp` | Brute force password tanpa plaintext (uji header 12 byte + CRC-32) |
| `src/jni.cpp` | Jembatan JNI ke `com.bkcrack.lib.BkCrack` |
| `CMakeLists.txt` | Build untuk NDK (`armeabi-v7a`, `arm64-v8a`, `x86`, `x86_64`) |

Core bkcrack (`../src/bkcrack`, `../include`) tidak diubah.

## Fungsi

| Fungsi Java | Butuh plaintext | Keterangan |
|---|---|---|
| `findKeys` | ya | known-plaintext attack, menghasilkan kunci X Y Z |
| `bruteforcePassword` | tidak | mencari password langsung dari arsip |
| `recoverPasswordFromKeys` | tidak | mencari password dari kunci yang sudah ada |
| `decipher` | tidak (butuh kunci) | mendekripsi satu entry |
| `cancel` | - | menghentikan operasi yang berjalan |

## Build

Dijalankan oleh GitHub Actions (`.github/workflows/build-native.yml`). Hasil ada di artifact `libbkcrack-<abi>`.
