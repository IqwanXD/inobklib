#ifndef BKCRACK_NATIVE_BRUTE_HPP
#define BKCRACK_NATIVE_BRUTE_HPP

#include <atomic>
#include <cstddef>
#include <string>

namespace bkn
{
struct BruteResult
{
    bool        found = false;
    std::string password;
};

/// Brute force password satu entry ZipCrypto tanpa plaintext.
/// Melempar std::runtime_error jika argumen tidak valid atau arsip tidak sesuai.
BruteResult bruteforcePassword(const std::string& zipPath, const std::string& entryName, const std::string& charset,
                               std::size_t minLen, std::size_t maxLen, int jobs, const std::atomic<bool>& cancel);
} // namespace bkn

#endif
