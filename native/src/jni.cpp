// JNI bridge untuk com.bkcrack.lib.BkCrack (lihat BkCrack.java).
// Nama fungsi di bawah harus sama dengan package dan class Java.
#include <jni.h>

#include <cstdio>
#include <string>

#include "bkcrack_api.h"

namespace
{
std::string toStd(JNIEnv* env, jstring s)
{
    if (!s)
        return {};
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string r(c);
    env->ReleaseStringUTFChars(s, c);
    return r;
}

void throwRuntime(JNIEnv* env, const char* msg)
{
    jclass cls = env->FindClass("java/lang/RuntimeException");
    if (cls)
        env->ThrowNew(cls, msg);
}

bool parseKeys(const std::string& text, uint32_t out[3])
{
    return std::sscanf(text.c_str(), "%x %x %x", &out[0], &out[1], &out[2]) == 3;
}

/// Mengubah hasil native menjadi jstring, null jika tidak ditemukan/dibatalkan, atau melempar exception.
jstring finishString(JNIEnv* env, int rc, const char* password, const char* err)
{
    if (rc == BK_OK)
        return env->NewStringUTF(password);
    if (rc == BK_NOT_FOUND || rc == BK_CANCELED)
        return nullptr;
    throwRuntime(env, err[0] ? err : "bkcrack: operasi gagal");
    return nullptr;
}
} // namespace

extern "C" {

JNIEXPORT jstring JNICALL
Java_com_bkcrack_lib_BkCrack_findKeys(JNIEnv* env, jclass, jstring zip, jstring entry, jstring plain, jint offset)
{
    const std::string z = toStd(env, zip), e = toStd(env, entry), p = toStd(env, plain);
    uint32_t keys[3] = {0, 0, 0};
    char err[512] = {0};
    const int rc = bk_find_keys(z.c_str(), e.c_str(), p.c_str(), offset, keys, err, sizeof err);
    if (rc == BK_OK)
    {
        char out[32];
        std::snprintf(out, sizeof out, "%08x %08x %08x", keys[0], keys[1], keys[2]);
        return env->NewStringUTF(out);
    }
    return finishString(env, rc, "", err);
}

JNIEXPORT jstring JNICALL
Java_com_bkcrack_lib_BkCrack_bruteforcePassword(JNIEnv* env, jclass, jstring zip, jstring entry, jstring charset,
                                                jint minLen, jint maxLen)
{
    const std::string z = toStd(env, zip), e = toStd(env, entry), cs = toStd(env, charset);
    char pw[256] = {0};
    char err[512] = {0};
    const int rc = bk_brute_password(z.c_str(), e.c_str(), cs.c_str(), static_cast<size_t>(minLen),
                                     static_cast<size_t>(maxLen), pw, sizeof pw, err, sizeof err);
    return finishString(env, rc, pw, err);
}

JNIEXPORT jstring JNICALL
Java_com_bkcrack_lib_BkCrack_recoverPasswordFromKeys(JNIEnv* env, jclass, jstring keys, jstring charset, jint minLen,
                                                     jint maxLen)
{
    uint32_t k[3] = {0, 0, 0};
    if (!parseKeys(toStd(env, keys), k))
    {
        throwRuntime(env, "kunci harus berformat: xxxxxxxx xxxxxxxx xxxxxxxx");
        return nullptr;
    }
    const std::string cs = toStd(env, charset);
    char pw[256] = {0};
    char err[512] = {0};
    const int rc = bk_recover_password_from_keys(k, cs.c_str(), static_cast<size_t>(minLen),
                                                 static_cast<size_t>(maxLen), pw, sizeof pw, err, sizeof err);
    return finishString(env, rc, pw, err);
}

JNIEXPORT void JNICALL
Java_com_bkcrack_lib_BkCrack_decipher(JNIEnv* env, jclass, jstring zip, jstring entry, jstring keys, jstring outPath,
                                      jboolean keepHeader)
{
    uint32_t k[3] = {0, 0, 0};
    if (!parseKeys(toStd(env, keys), k))
    {
        throwRuntime(env, "kunci harus berformat: xxxxxxxx xxxxxxxx xxxxxxxx");
        return;
    }
    const std::string z = toStd(env, zip), e = toStd(env, entry), o = toStd(env, outPath);
    char err[512] = {0};
    if (bk_decipher(z.c_str(), e.c_str(), k, o.c_str(), keepHeader ? 1 : 0, err, sizeof err) != BK_OK)
        throwRuntime(env, err[0] ? err : "bkcrack: dekripsi gagal");
}

JNIEXPORT void JNICALL
Java_com_bkcrack_lib_BkCrack_cancel(JNIEnv*, jclass)
{
    bk_cancel();
}

} // extern "C"
