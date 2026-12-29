#pragma once

#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace netpulse {

// Read-only, pointer-free POSIX mmap handle supporting both host file paths
// and uncompressed Android AssetFileDescriptor (fd, startOffset, length) ranges.
class MmapFile {
public:
    MmapFile() = default;
    ~MmapFile() { unmap(); }

    MmapFile(const MmapFile&) = delete;
    MmapFile& operator=(const MmapFile&) = delete;

    MmapFile(MmapFile&& other) noexcept
        : mapBase_(other.mapBase_),
          mapLen_(other.mapLen_),
          data_(other.data_),
          size_(other.size_) {
        other.mapBase_ = nullptr;
        other.mapLen_ = 0;
        other.data_ = nullptr;
        other.size_ = 0;
    }

    MmapFile& operator=(MmapFile&& other) noexcept {
        if (this != &other) {
            unmap();
            mapBase_ = other.mapBase_;
            mapLen_ = other.mapLen_;
            data_ = other.data_;
            size_ = other.size_;
            other.mapBase_ = nullptr;
            other.mapLen_ = 0;
            other.data_ = nullptr;
            other.size_ = 0;
        }
        return *this;
    }

    bool mapFdRange(int fd, int64_t offset, int64_t length) noexcept {
        unmap();
        if (fd < 0 || offset < 0 || length <= 0) return false;

        long pageSize = ::sysconf(_SC_PAGESIZE);
        if (pageSize <= 0) pageSize = 4096;
        const int64_t pageMask = static_cast<int64_t>(pageSize) - 1;
        const int64_t alignedOffset = offset & ~pageMask;
        const size_t delta = static_cast<size_t>(offset - alignedOffset);
        const size_t mapLen = delta + static_cast<size_t>(length);

        void* addr = ::mmap(nullptr, mapLen, PROT_READ, MAP_PRIVATE, fd, static_cast<off_t>(alignedOffset));
        if (addr == MAP_FAILED) return false;

        mapBase_ = addr;
        mapLen_ = mapLen;
        data_ = static_cast<const uint8_t*>(addr) + delta;
        size_ = static_cast<size_t>(length);
        return true;
    }

    bool mapFilePath(const char* path) noexcept {
        unmap();
        if (path == nullptr || path[0] == '\0') return false;
        int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        struct stat st{};
        if (::fstat(fd, &st) != 0 || st.st_size <= 0) {
            ::close(fd);
            return false;
        }
        const bool ok = mapFdRange(fd, 0, static_cast<int64_t>(st.st_size));
        ::close(fd);
        return ok;
    }

    void unmap() noexcept {
        if (mapBase_ != nullptr && mapLen_ > 0) {
            ::munmap(mapBase_, mapLen_);
        }
        mapBase_ = nullptr;
        mapLen_ = 0;
        data_ = nullptr;
        size_ = 0;
    }

    bool isMapped() const noexcept { return data_ != nullptr && size_ > 0; }
    const uint8_t* data() const noexcept { return data_; }
    size_t size() const noexcept { return size_; }

private:
    void* mapBase_ = nullptr;
    size_t mapLen_ = 0;
    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
};

} // namespace netpulse
