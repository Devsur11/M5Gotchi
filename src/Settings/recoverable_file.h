#pragma once

#include <FS.h>
#include <cerrno>
#include <cstring>
#include <initializer_list>
#include <sys/stat.h>

namespace recoverable_file {

enum class Status { Missing, Invalid, Unavailable, Valid };

struct Paths {
    const char *primary;
    const char *backup;
    const char *pending;
};

#ifdef USE_LITTLEFS
constexpr char mountPoint[] = "/littlefs";
#else
constexpr char mountPoint[] = "/sd";
#endif

// The caller holds the storage lock for the duration of each operation.
template <typename Parse>
Status read(fs::FS &storage, const char *path, Parse parse) {
    // FS::exists() also returns false on read errors. Only ENOENT means a
    // missing snapshot. The firmware mounts FSYS at its Arduino default path.
    String fullPath(mountPoint);
    if (fullPath.length() == 0 || !fullPath.concat(path)) return Status::Unavailable;
    struct stat info;
    if (stat(fullPath.c_str(), &info) != 0)
        return errno == ENOENT ? Status::Missing : Status::Unavailable;
    File file = storage.open(path, FILE_READ);
    if (!file || file.isDirectory()) return Status::Unavailable;
    return parse(file);
}

struct LoadResult {
    const char *path;
    bool missing;      // no copy exists at all
    bool unavailable;  // at least one copy could not be read (I/O error), so it may still be good
};

template <typename Parse>
LoadResult load(fs::FS &storage, const Paths &paths, Parse parse) {
    bool missing = true;
    bool unavailable = false;
    for (const char *path : {paths.primary, paths.backup, paths.pending}) {
        const Status status = read(storage, path, parse);
        if (status == Status::Valid) return {path, false, false};
        if (status != Status::Missing) missing = false;
        if (status == Status::Unavailable) unavailable = true;
    }
    return {nullptr, missing, unavailable};
}

// Every existing copy is definitely corrupt: rename each to "<path>.corrupt" so
// the data is kept for inspection, and the next write starts from a clean slate.
inline bool quarantine(fs::FS &storage, const Paths &paths) {
    bool ok = true;
    for (const char *path : {paths.primary, paths.backup, paths.pending}) {
        if (!storage.exists(path)) continue;
        String target(path);
        target += ".corrupt";
        if (storage.exists(target.c_str())) storage.remove(target.c_str());
        if (!storage.rename(path, target.c_str())) ok = false;
    }
    return ok;
}

inline bool matches(fs::FS &storage, const char *path, const String &data) {
    File file = storage.open(path, FILE_READ);
    if (!file || file.size() != data.length()) return false;
    uint8_t buffer[128];
    for (size_t offset = 0; offset < data.length();) {
        const size_t remaining = data.length() - offset;
        const size_t count = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
        if (file.read(buffer, count) != count ||
            memcmp(buffer, data.c_str() + offset, count) != 0) {
            return false;
        }
        offset += count;
    }
    return true;
}

template <typename Parse>
bool write(fs::FS &storage, const Paths &paths, const String &data, Parse parse) {
    if (data.length() == 0) return false;

    const Status primary = read(storage, paths.primary, parse);
    if (primary == Status::Unavailable) return false;

    // Keep the last readable copy even if startup recovered from another file.
    if (primary != Status::Valid) {
        const Status backup = read(storage, paths.backup, parse);
        if (backup == Status::Unavailable) return false;
        if (backup != Status::Valid) {
            const Status pending = read(storage, paths.pending, parse);
            if (pending == Status::Valid) {
                if (backup != Status::Missing && !storage.remove(paths.backup)) return false;
                if (!storage.rename(paths.pending, paths.backup)) return false;
            } else if (primary != Status::Missing || backup != Status::Missing ||
                       pending != Status::Missing) {
                return false;
            }
        }
    }

    File file = storage.open(paths.pending, FILE_WRITE);
    if (!file) return false;
    const size_t written = file.print(data);
    file.flush();
    file.close();
    if (written != data.length() || !matches(storage, paths.pending, data)) return false;

    if (primary == Status::Valid) {
        if (storage.exists(paths.backup) && !storage.remove(paths.backup)) return false;
        if (!storage.rename(paths.primary, paths.backup)) return false;
    } else if (primary == Status::Invalid && !storage.remove(paths.primary)) {
        return false;
    }

    return storage.rename(paths.pending, paths.primary);
}

} // namespace recoverable_file
