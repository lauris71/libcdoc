// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include <filesystem>
#include <fstream>

// std::ios::noreplace (C++23, P2467) is missing from older standard
// libraries - notably libstdc++ before GCC 13 (Ubuntu 22.04). There the
// file is created with O_CREAT|O_EXCL|O_NOFOLLOW semantics at the OS level
// and written through the descriptor instead. On Windows both noreplace and
// _wopen(_O_EXCL) follow a dangling symlink and create its target.
#if defined(_WIN32)
#include <windows.h>
#elif defined(__cpp_lib_ios_noreplace)
#define LIBCDOC_EXCLUSIVE_FILE_VIA_STREAM 1
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace libcdoc {

// Library-private (not installed, not exported): the extraction sinks hold
// it behind a pointer so its layout never leaks into the public ABI.

/**
 * @brief Output file created exclusively and without following symlinks
 *
 * open() atomically refuses any existing entry at the path - a regular
 * file, a directory or a (dangling) symlink - so a check-then-open race or
 * a planted link can never redirect the write or truncate an unrelated
 * file. Backends: std::ios::noreplace where the standard library provides
 * it, otherwise the equivalent O_CREAT|O_EXCL|O_NOFOLLOW create. On Windows
 * CreateFileW with CREATE_NEW and FILE_FLAG_OPEN_REPARSE_POINT, which
 * refuses an existing symlink instead of creating its target.
 *
 * Mirrors the std::ofstream surface used by the extraction sinks.
 */
class ExclusiveOutputFile {
public:
    ExclusiveOutputFile() = default;
    ~ExclusiveOutputFile() { close(); }

    ExclusiveOutputFile(const ExclusiveOutputFile&) = delete;
    ExclusiveOutputFile& operator=(const ExclusiveOutputFile&) = delete;

    /**
     * @brief Create the file and open it for writing
     *
     * @param path the file to create
     * @return true when the file is now open; false when any entry already
     *         exists at the path or the create failed for another reason
     */
    bool open(const std::filesystem::path& path) {
        close();
#ifdef LIBCDOC_EXCLUSIVE_FILE_VIA_STREAM
        ofs.clear();
        ofs.open(path, std::ios_base::binary | std::ios_base::noreplace);
        return ofs.is_open();
#elif defined(_WIN32)
        bad_ = false;
        h_ = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        return h_ != INVALID_HANDLE_VALUE;
#else
        bad_ = false;
        do {
            fd_ = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0666);
        } while (fd_ < 0 && errno == EINTR);
        return fd_ >= 0;
#endif
    }

    /// True while the file is open for writing.
    bool is_open() const {
#ifdef LIBCDOC_EXCLUSIVE_FILE_VIA_STREAM
        return ofs.is_open();
#elif defined(_WIN32)
        return h_ != INVALID_HANDLE_VALUE;
#else
        return fd_ >= 0;
#endif
    }

    /// Write bytes; a failure is sticky and reported by bad().
    void write(const char* data, std::streamsize size) {
#ifdef LIBCDOC_EXCLUSIVE_FILE_VIA_STREAM
        ofs.write(data, size);
#elif defined(_WIN32)
        while (size > 0) {
            DWORD chunk = (size > (1 << 30)) ? (1u << 30) : (DWORD) size;
            DWORD n = 0;
            if (h_ == INVALID_HANDLE_VALUE || !WriteFile(h_, data, chunk, &n, nullptr) || n == 0) {
                bad_ = true;
                return;
            }
            data += n;
            size -= n;
        }
#else
        while (size > 0) {
            ssize_t n = (fd_ >= 0) ? ::write(fd_, data, (size_t) size) : -1;
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                bad_ = true;
                return;
            }
            data += n;
            size -= n;
        }
#endif
    }

    /// Close the file (idempotent); close failures set bad().
    void close() {
#ifdef LIBCDOC_EXCLUSIVE_FILE_VIA_STREAM
        if (ofs.is_open()) ofs.close();
#elif defined(_WIN32)
        if (h_ != INVALID_HANDLE_VALUE) {
            if (!CloseHandle(h_)) bad_ = true;
            h_ = INVALID_HANDLE_VALUE;
        }
#else
        if (fd_ >= 0) {
            // Not retried on EINTR: on Linux the descriptor is released
            // even when close() reports EINTR, and a retry could close an
            // unrelated descriptor that was just reused.
            if (::close(fd_) != 0 && errno != EINTR) bad_ = true;
            fd_ = -1;
        }
#endif
    }

    /// Sticky failure state of the last write or close (ofstream::bad()).
    bool bad() const {
#ifdef LIBCDOC_EXCLUSIVE_FILE_VIA_STREAM
        return ofs.bad();
#else
        return bad_;
#endif
    }

private:
#ifdef LIBCDOC_EXCLUSIVE_FILE_VIA_STREAM
    std::ofstream ofs;
#elif defined(_WIN32)
    HANDLE h_ = INVALID_HANDLE_VALUE;
    bool bad_ = false;
#else
    int fd_ = -1;
    bool bad_ = false;
#endif
};

}
