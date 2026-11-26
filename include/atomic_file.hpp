#pragma once

#include <atomic>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <cstdint>
#include <sys/random.h>
#include <fcntl.h>
#include <string>
#include <unistd.h>

inline bool write_atomic_file(const std::string& filename, const std::string& content,
                              std::string& error, bool sync_directory = false,
                              const std::atomic<bool>* cancelled = nullptr) {
    if (filename.empty() || filename.find('\0') != std::string::npos) {
        error = "invalid output filename";
        return false;
    }
    const auto slash = filename.find_last_of('/');
    const std::string directory = slash == std::string::npos ? std::string{} : filename.substr(0, slash + 1);
    const std::string base = slash == std::string::npos ? filename : filename.substr(slash + 1);
    if (base.empty() || base == "." || base == "..") {
        error = "invalid output filename";
        return false;
    }
    struct DirectoryHandle {
        int fd;
        ~DirectoryHandle() { if (fd >= 0) close(fd); }
    };
    const DirectoryHandle parent{open(directory.empty() ? "." : directory.c_str(),
                                      (sync_directory ? O_RDONLY : O_PATH) | O_DIRECTORY | O_CLOEXEC)};
    if (parent.fd < 0) {
        error = "cannot open output directory: " + std::string(std::strerror(errno));
        return false;
    }
    std::string temporary;
    int descriptor = -1;
    for (int attempt = 0; attempt < 32; ++attempt) {
        uint64_t nonce{};
        ssize_t bytes;
        do { bytes = getrandom(&nonce, sizeof(nonce), 0); } while (bytes < 0 && errno == EINTR);
        if (bytes != sizeof(nonce)) {
            if (bytes >= 0) errno = EIO;
            break;
        }
        temporary = ".dark-nexus.tmp." + std::to_string(nonce);
        if (temporary == base) continue;
        descriptor = openat(parent.fd, temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (descriptor >= 0 || errno != EEXIST) break;
    }
    if (descriptor < 0) {
        error = "cannot create output for " + filename + ": " + std::strerror(errno);
        return false;
    }
    bool success = true;
    int failure = 0;
    std::size_t position = 0;
    while (success && position < content.size()) {
        const auto written = write(descriptor, content.data() + position, content.size() - position);
        if (written > 0) position += static_cast<std::size_t>(written);
        else if (written < 0 && errno == EINTR) continue;
        else { success = false; failure = written == 0 ? EIO : errno; }
    }
    if (success && fsync(descriptor) != 0) { success = false; failure = errno; }
    if (close(descriptor) != 0 && success) { success = false; failure = errno; }
    if (success && cancelled && cancelled->load()) { success = false; failure = ECANCELED; }
    if (success && renameat(parent.fd, temporary.c_str(), parent.fd, base.c_str()) != 0) { success = false; failure = errno; }
    if (!success) {
        unlinkat(parent.fd, temporary.c_str(), 0);
        error = "cannot write " + filename + ": " + std::strerror(failure);
        return false;
    }
    if (!sync_directory) return true;
    int sync_result;
    do { sync_result = fsync(parent.fd); } while (sync_result < 0 && errno == EINTR);
    const int sync_error = errno;
    if (sync_result < 0) error = "published " + filename + " but cannot sync output directory: " + std::string(std::strerror(sync_error));
    return sync_result == 0;
}
