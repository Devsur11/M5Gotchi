#include "achievements.h"
#include "settings.h"
#include "crypto.h"
#include "logger.h"
#include "../Settings/recoverable_file.h"
#include <time.h>

// Global achievements state
static std::vector<AchievementState> g_achievements(ACH_COUNT);
static bool g_achievements_loaded = false;

const AchievementData* achievements_get_data(AchievementID id) {
    if (id >= ACH_COUNT) return nullptr;
    return &ACHIEVEMENTS[id];
}

bool achievements_is_unlocked(AchievementID id) {
    if (id >= ACH_COUNT) return false;
    return g_achievements[id].unlocked;
}

uint32_t achievements_get_unlock_time(AchievementID id) {
    if (id >= ACH_COUNT) return 0;
    return g_achievements[id].unlock_time;
}

uint8_t achievements_get_unlocked_count() {
    uint8_t count = 0;
    for (const auto& ach : g_achievements) {
        if (ach.unlocked) count++;
    }
    return count;
}

const std::vector<AchievementState>& achievements_get_all_states() {
    return g_achievements;
}

static constexpr recoverable_file::Paths achievementPaths{
    ACHIEVEMENTS_CONFIG_FILE, ACHIEVEMENTS_CONFIG_FILE ".bak", ACHIEVEMENTS_CONFIG_FILE ".tmp"
};

static recoverable_file::Status parseAchievements(File &file, JsonDocument &doc) {
    using recoverable_file::Status;
    const size_t size = file.size();
    if (size == 0) return Status::Invalid;
    const String encrypted = file.readString();
    if (encrypted.length() != size) return Status::Unavailable;
    std::vector<uint8_t> decrypted;
    if (!pwngrid::crypto::decryptWithPassword(encrypted, originalMacAddress, decrypted))
        return Status::Invalid;

    const auto error = deserializeJson(doc, decrypted.data(), decrypted.size());
    if (error == DeserializationError::NoMemory) return Status::Unavailable;
    if (error || !doc.is<JsonArray>() || doc.as<JsonArray>().size() == 0) return Status::Invalid;
    return Status::Valid;
}

bool achievements_load() {
    JsonDocument doc;
    SD_LOCK();
    const auto loaded = recoverable_file::load(FSYS, achievementPaths, [&doc](File &file) {
        return parseAchievements(file, doc);
    });
    if (!loaded.path && !loaded.missing && !loaded.unavailable) {
        // Every copy is corrupt: keep them as *.corrupt so future saves aren't blocked
        recoverable_file::quarantine(FSYS, achievementPaths);
        logMessage("Achievements corrupt; moved to *.corrupt");
    }
    SD_UNLOCK();
    if (!loaded.path) {
        if (!loaded.missing && loaded.unavailable)
            logMessage("Achievements could not be read; preserving all copies");
        return false;
    }
    if (loaded.path != achievementPaths.primary) logMessage("Recovered achievements from saved copy");

    JsonArray arr = doc.as<JsonArray>();
    for (uint8_t i = 0; i < ACH_COUNT && i < arr.size(); i++) {
        JsonObject obj = arr[i];
        g_achievements[i].unlocked = obj["unlocked"] | false;
        g_achievements[i].unlock_time = obj["time"] | 0;
    }

    logMessage("Achievements loaded: " + String(achievements_get_unlocked_count()) + "/" + String(ACH_COUNT));
    return true;
}

bool achievements_save() {
    JsonDocument doc;
    JsonArray arr = doc.to<JsonArray>();

    for (uint8_t i = 0; i < ACH_COUNT; i++) {
        JsonObject obj = arr.add<JsonObject>();
        obj["id"] = i;
        obj["unlocked"] = g_achievements[i].unlocked;
        obj["time"] = g_achievements[i].unlock_time;
    }

    String json_str;
    if (doc.overflowed() || serializeJson(doc, json_str) != measureJson(doc)) return false;

    // Encrypt using device MAC as secret
    String device_mac = originalMacAddress;
    std::vector<uint8_t> json_bytes((const uint8_t*)json_str.c_str(), 
                                     (const uint8_t*)json_str.c_str() + json_str.length());
    String encrypted = pwngrid::crypto::encryptWithPassword(json_bytes, device_mac);

    SD_LOCK();
    const bool saved = recoverable_file::write(FSYS, achievementPaths, encrypted, [](File &file) {
        JsonDocument existing;
        return parseAchievements(file, existing);
    });
    SD_UNLOCK();

    if (!saved) {
        logMessage("Failed to write achievements config");
        return false;
    }

    logMessage("Achievements saved");
    return true;
}

bool achievements_register(AchievementID id) {
    if (id >= ACH_COUNT) return false;

    // Already unlocked?
    if (g_achievements[id].unlocked) return true;

    // Unlock it
    g_achievements[id].unlocked = true;
    g_achievements[id].unlock_time = (uint32_t)time(nullptr);

    logMessage("Achievement unlocked: " + String(id) + " - " + String(ACHIEVEMENTS[id].name));

    // Persist
    if (!achievements_save()) {
        logMessage("Warning: Failed to save achievement unlock");
        return false;
    }

    return true;
}

void achievements_init() {
    // Initialize all to unlocked=false
    for (uint8_t i = 0; i < ACH_COUNT; i++) {
        g_achievements[i].unlock_time = 0;
        g_achievements[i].unlocked = false;
    }

    // Try to load from storage
    achievements_load();
    g_achievements_loaded = true;
}
