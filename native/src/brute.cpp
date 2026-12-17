#include "brute.hpp"

#include <bkcrack/Keys.hpp>
#include <bkcrack/Zip.hpp>
#include <bkcrack/file.hpp>

#include <zlib.h>

#include <cstdint>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

namespace bkn
{
namespace
{
constexpr std::size_t kHeaderSize = 12;
constexpr std::size_t kMaxPasswordLen = 16;

std::uint32_t crc32Of(const std::vector<std::uint8_t>& data)
{
    std::uint32_t c = 0xFFFFFFFFu;
    for (const auto b : data)
    {
        c ^= b;
        for (int k = 0; k < 8; ++k)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

/// data: isi entry setelah header enkripsi dibuang (masih terkompresi jika method 8)
bool verifyData(const std::vector<std::uint8_t>& data, std::uint16_t method, std::uint64_t usize, std::uint32_t crc)
{
    if (method == 0)
        return data.size() == usize && crc32Of(data) == crc;

    if (method == 8)
    {
        std::vector<std::uint8_t> out(usize > 0 ? usize : 1);
        z_stream s{};
        if (inflateInit2(&s, -MAX_WBITS) != Z_OK)
            return false;
        s.next_in   = const_cast<Bytef*>(data.data());
        s.avail_in  = static_cast<uInt>(data.size());
        s.next_out  = out.data();
        s.avail_out = static_cast<uInt>(out.size());
        const int r = inflate(&s, Z_FINISH);
        const bool ok = (r == Z_STREAM_END) && s.total_out == usize;
        inflateEnd(&s);
        if (!ok)
            return false;
        out.resize(static_cast<std::size_t>(usize));
        return crc32Of(out) == crc;
    }
    return false;
}

/// Uji satu kandidat password. Murah untuk kandidat salah: berhenti setelah 12 byte header.
bool checkPassword(const std::string& pw, const std::vector<std::uint8_t>& packed, std::uint8_t check,
                   std::uint16_t method, std::uint64_t usize, std::uint32_t crc)
{
    Keys k{pw};
    std::uint8_t last = 0;
    for (std::size_t i = 0; i < kHeaderSize; ++i)
    {
        last = packed[i] ^ k.getK();
        k.update(last);
    }
    if (last != check)
        return false;

    std::vector<std::uint8_t> data;
    data.reserve(packed.size() - kHeaderSize);
    for (std::size_t i = kHeaderSize; i < packed.size(); ++i)
    {
        const std::uint8_t p = packed[i] ^ k.getK();
        k.update(p);
        data.push_back(p);
    }
    return verifyData(data, method, usize, crc);
}
} // namespace

BruteResult bruteforcePassword(const std::string& zipPath, const std::string& entryName, const std::string& charset,
                               std::size_t minLen, std::size_t maxLen, int jobs, const std::atomic<bool>& cancel)
{
    if (charset.empty())
        throw std::runtime_error("charset kosong");
    if (minLen < 1 || maxLen < minLen || maxLen > kMaxPasswordLen)
        throw std::runtime_error("panjang tidak valid (1 sampai 16, min <= max)");
    if (jobs < 1)
        jobs = 1;

    auto        stream  = openInput(zipPath);
    const auto  archive = Zip{stream};
    const auto  entry   = archive[entryName];
    Zip::checkEncryption(entry, Zip::Encryption::Traditional);

    const auto packed = archive.load(entry);
    if (packed.size() < kHeaderSize)
        throw std::runtime_error("data entry terlalu kecil");

    const auto check  = entry.checkByte;
    const auto method = static_cast<std::uint16_t>(entry.compression);
    const auto usize  = entry.uncompressedSize;
    const auto crc    = entry.crc32;

    const std::vector<char> cs(charset.begin(), charset.end());
    const std::uint64_t     n = cs.size();

    for (std::size_t len = minLen; len <= maxLen; ++len)
    {
        // jumlah kandidat untuk panjang ini: n^len
        std::uint64_t total = 1;
        for (std::size_t i = 0; i < len; ++i)
        {
            if (total > std::numeric_limits<std::uint64_t>::max() / n)
                throw std::runtime_error("ruang pencarian terlalu besar");
            total *= n;
        }

        std::atomic<bool> found{false};
        std::mutex        resultMutex;
        std::string       result;

        auto worker = [&](std::uint64_t first) {
            for (std::uint64_t i = first; i < total && !found.load() && !cancel.load();
                 i += static_cast<std::uint64_t>(jobs))
            {
                std::string pw(len, '\0');
                std::uint64_t x = i;
                for (std::size_t j = len; j-- > 0;)
                {
                    pw[j] = cs[x % n];
                    x /= n;
                }
                if (checkPassword(pw, packed, check, method, usize, crc))
                {
                    std::lock_guard<std::mutex> lock(resultMutex);
                    if (!found.load())
                    {
                        result = pw;
                        found  = true;
                    }
                    return;
                }
            }
        };

        std::vector<std::thread> pool;
        pool.reserve(static_cast<std::size_t>(jobs));
        for (int t = 0; t < jobs; ++t)
            pool.emplace_back(worker, static_cast<std::uint64_t>(t));
        for (auto& th : pool)
            th.join();

        if (found.load())
            return {true, result};
        if (cancel.load())
            return {false, {}};
    }
    return {false, {}};
}
} // namespace bkn
