#include "bkcrack_api.h"

#include "brute.hpp"

#include <bkcrack/Attack.hpp>
#include <bkcrack/Data.hpp>
#include <bkcrack/Keys.hpp>
#include <bkcrack/Progress.hpp>
#include <bkcrack/Zip.hpp>
#include <bkcrack/Zreduction.hpp>
#include <bkcrack/file.hpp>
#include <bkcrack/password.hpp>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <exception>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace
{
constexpr std::size_t kPlainFilePrefix = 1 << 20; // sama dengan default CLI

std::atomic<bool>      g_cancel{false};
std::atomic<Progress*> g_progress{nullptr};

void setError(char* err, std::size_t errLen, const std::string& msg)
{
    if (err && errLen > 0)
    {
        const std::size_t n = std::min(msg.size(), errLen - 1);
        std::memcpy(err, msg.data(), n);
        err[n] = '\0';
    }
}

void copyOut(const std::string& s, char* out, std::size_t outLen)
{
    std::memcpy(out, s.c_str(), s.size() + 1);
    (void)outLen;
}

int jobCount()
{
    const unsigned n = std::thread::hardware_concurrency();
    return n == 0 ? 1 : static_cast<int>(n);
}
} // namespace

extern "C" {

int bk_find_keys(const char* zipPath, const char* entry, const char* plainPath, int offset, uint32_t outKeys[3],
                 char* err, size_t errLen)
{
    try
    {
        g_cancel = false;
        auto plaintext = std::vector<std::uint8_t>{};
        if (plainPath && *plainPath)
        {
            auto plainStream = openInput(plainPath);
            plaintext        = loadStream(plainStream, kPlainFilePrefix);
        }

        auto needed = Data::encryptionHeaderSize;
        if (!plaintext.empty())
            needed = std::max(needed, Data::encryptionHeaderSize + offset + plaintext.size());

        auto       cipherStream = openInput(zipPath);
        const auto archive      = Zip{cipherStream};
        const auto zipEntry     = archive[std::string{entry}];
        Zip::checkEncryption(zipEntry, Zip::Encryption::Traditional);
        auto ciphertext = archive.load(zipEntry, needed);

        const auto data = Data{std::move(ciphertext), std::optional<std::uint8_t>{zipEntry.checkByte},
                               std::move(plaintext), offset, {}};

        auto sink     = std::ostringstream{};
        auto progress = Progress{sink};
        g_progress.store(&progress);

        auto zr = Zreduction{data.keystream};
        if (data.keystream.size() > Attack::contiguousSize)
            zr.reduce(progress);
        zr.generate();

        auto       start     = 0;
        const auto solutions = attack(data, zr.getCandidates(), start, zr.getIndex(), jobCount(), false, progress);
        g_progress.store(nullptr);

        if (g_cancel.load() || progress.state == Progress::State::Canceled)
            return BK_CANCELED;
        if (solutions.empty())
            return BK_NOT_FOUND;

        outKeys[0] = solutions.front().getX();
        outKeys[1] = solutions.front().getY();
        outKeys[2] = solutions.front().getZ();
        return BK_OK;
    }
    catch (const std::exception& e)
    {
        g_progress.store(nullptr);
        setError(err, errLen, e.what());
        return BK_ERROR;
    }
}

int bk_brute_password(const char* zipPath, const char* entry, const char* charset, size_t minLen, size_t maxLen,
                      char* outPassword, size_t outLen, char* err, size_t errLen)
{
    try
    {
        g_cancel = false;
        const auto result = bkn::bruteforcePassword(zipPath, entry ? entry : "", charset ? charset : "", minLen,
                                                    maxLen, jobCount(), g_cancel);
        if (g_cancel.load())
            return BK_CANCELED;
        if (!result.found)
            return BK_NOT_FOUND;
        if (!outPassword || outLen < result.password.size() + 1)
        {
            setError(err, errLen, "buffer password terlalu kecil");
            return BK_ERROR;
        }
        copyOut(result.password, outPassword, outLen);
        return BK_OK;
    }
    catch (const std::exception& e)
    {
        setError(err, errLen, e.what());
        return BK_ERROR;
    }
}

int bk_recover_password_from_keys(const uint32_t keys[3], const char* charset, size_t minLen, size_t maxLen,
                                  char* outPassword, size_t outLen, char* err, size_t errLen)
{
    try
    {
        g_cancel = false;
        const std::string cs = charset ? charset : "";
        if (cs.empty())
        {
            setError(err, errLen, "charset kosong");
            return BK_ERROR;
        }
        const auto cset = std::vector<std::uint8_t>(cs.begin(), cs.end());

        auto sink     = std::ostringstream{};
        auto progress = Progress{sink};
        g_progress.store(&progress);

        auto       start     = std::string{};
        const auto passwords = recoverPassword(Keys{keys[0], keys[1], keys[2]}, cset, minLen, maxLen, start,
                                               jobCount(), false, progress);
        g_progress.store(nullptr);

        if (g_cancel.load() || progress.state == Progress::State::Canceled)
            return BK_CANCELED;
        if (passwords.empty())
            return BK_NOT_FOUND;
        if (!outPassword || outLen < passwords.front().size() + 1)
        {
            setError(err, errLen, "buffer password terlalu kecil");
            return BK_ERROR;
        }
        copyOut(passwords.front(), outPassword, outLen);
        return BK_OK;
    }
    catch (const std::exception& e)
    {
        g_progress.store(nullptr);
        setError(err, errLen, e.what());
        return BK_ERROR;
    }
}

int bk_decipher(const char* zipPath, const char* entry, const uint32_t keys[3], const char* outPath, int keepHeader,
                char* err, size_t errLen)
{
    try
    {
        auto       cipherStream = openInput(zipPath);
        const auto archive      = Zip{cipherStream};
        const auto zipEntry     = archive[std::string{entry}];
        Zip::checkEncryption(zipEntry, Zip::Encryption::Traditional);

        archive.seek(zipEntry);
        auto out = openOutput(outPath);
        decipher(cipherStream, zipEntry.packedSize,
                 keepHeader ? 0 : static_cast<std::size_t>(Data::encryptionHeaderSize), out,
                 Keys{keys[0], keys[1], keys[2]});
        return BK_OK;
    }
    catch (const std::exception& e)
    {
        setError(err, errLen, e.what());
        return BK_ERROR;
    }
}

void bk_cancel(void)
{
    g_cancel = true;
    if (Progress* p = g_progress.load())
        p->state = Progress::State::Canceled;
}

} // extern "C"
