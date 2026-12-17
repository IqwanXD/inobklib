/*
 * bkcrack native API (C ABI, dipanggil dari JNI).
 *
 * Return code:
 *   BK_OK         berhasil
 *   BK_NOT_FOUND  selesai tanpa hasil (password/kunci tidak ada di ruang pencarian)
 *   BK_CANCELED   dihentikan lewat bk_cancel()
 *   BK_ERROR      gagal, pesan ada di buffer err
 */
#ifndef BKCRACK_API_H
#define BKCRACK_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BK_OK         0
#define BK_NOT_FOUND  1
#define BK_CANCELED   2
#define BK_ERROR     -1

/* Cari kunci internal (X, Y, Z) dengan known-plaintext attack. Butuh plaintext. */
int bk_find_keys(const char* zip_path, const char* entry, const char* plain_path, int offset,
                 uint32_t out_keys[3], char* err, size_t err_len);

/* Cari password langsung dari arsip (brute force). TIDAK butuh plaintext.
 * Setiap kandidat diuji ke header enkripsi, lalu hasil didekripsi dan dicocokkan dengan CRC-32. */
int bk_brute_password(const char* zip_path, const char* entry, const char* charset, size_t min_len,
                      size_t max_len, char* out_password, size_t out_len, char* err, size_t err_len);

/* Cari password dari kunci internal yang sudah diketahui (hasil bk_find_keys). */
int bk_recover_password_from_keys(const uint32_t keys[3], const char* charset, size_t min_len, size_t max_len,
                                  char* out_password, size_t out_len, char* err, size_t err_len);

/* Dekripsi satu entry dengan kunci internal. keep_header != 0 menyimpan header enkripsi. */
int bk_decipher(const char* zip_path, const char* entry, const uint32_t keys[3], const char* out_path,
                int keep_header, char* err, size_t err_len);

/* Hentikan operasi yang sedang berjalan. Aman dipanggil dari thread mana pun. */
void bk_cancel(void);

#ifdef __cplusplus
}
#endif

#endif /* BKCRACK_API_H */
