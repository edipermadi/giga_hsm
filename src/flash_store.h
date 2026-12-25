// Journalled storage in the last two 128 KB sectors of internal flash
// (0x081C0000-0x081FFFFF). Each save appends a record; the newest valid one
// wins, so losing power during a save keeps the previous state. The extra keys
// have the sector before those (0x081A0000) and are written only when created.
// The AES and HMAC keys take turns in the two sectors before that (0x08160000):
// the new copy is written and checked before the old one is erased.
#pragma once
#ifdef ARDUINO
#include <Arduino.h>
#include <mbed.h>

#include "hsm_types.h"

class FlashStore : public hsm::Store {
public:
    bool begin();

    bool load(hsm::CardState &state) override;
    bool save(const hsm::CardState &state) override;
    bool loadExtra(hsm::ExtraKeys &keys) override;
    bool saveExtra(const hsm::ExtraKeys &keys) override;
    bool loadSecrets(hsm::SecretTable &keys) override;
    bool saveSecrets(const hsm::SecretTable &keys, hsm::Progress progress) override;
    bool wipe(hsm::Progress progress) override;

private:
    struct Record {
        uint32_t magic;
        uint32_t version;
        uint32_t sequence;
        uint32_t crc; // over sequence and state
        hsm::CardState state;
    };
    struct ExtraRecord {
        uint32_t magic;
        uint32_t version;
        uint32_t reserved;
        uint32_t crc; // over keys
        hsm::ExtraKeys keys;
    };
    struct SecretRecord {
        uint32_t magic;
        uint32_t version;
        uint32_t sequence;
        uint32_t crc; // over sequence and keys
        hsm::SecretTable keys;
    };
    static constexpr uint32_t kSectorSize = 128 * 1024;
    static constexpr uint32_t kBase = 0x081C0000;
    static constexpr uint32_t kExtraBase = kBase - kSectorSize;
    static constexpr uint32_t kSecretBase = kExtraBase - 2 * kSectorSize;
    static constexpr uint32_t kSecretSize = (sizeof(SecretRecord) + 31) & ~31u;
    static constexpr uint32_t kExtraSize = (sizeof(ExtraRecord) + 31) & ~31u;
    static constexpr uint32_t kSlotSize = (sizeof(Record) + 31) & ~31u; // flash word: 32 bytes
    static constexpr uint32_t kSlotsPerSector = kSectorSize / kSlotSize;

    static uint32_t slotAddress(uint32_t sector, uint32_t slot) {
        return kBase + sector * kSectorSize + slot * kSlotSize;
    }
    static uint32_t checksum(const Record &r);
    static uint32_t checksum(const SecretRecord &r);
    bool readSecrets(uint32_t sector);
    bool clearSecrets(uint32_t sector);
    bool readSlot(uint32_t sector, uint32_t slot);
    bool slotBlank(uint32_t sector, uint32_t slot);
    bool writeSlot(uint32_t sector, uint32_t slot);

    mbed::FlashIAP _flash;
    uint32_t _sector = 0;
    uint32_t _nextSlot = 0;
    uint32_t _sequence = 0;
    uint32_t _secretSector = 1;
    uint32_t _secretSequence = 0;
    union {
        Record _record;
        uint8_t _raw[kSlotSize] __attribute__((aligned(32)));
    };
    uint8_t _check[kSlotSize] __attribute__((aligned(32)));
    union {
        ExtraRecord _extra;
        uint8_t _extraRaw[kExtraSize] __attribute__((aligned(32)));
    };
    union {
        SecretRecord _secret;
        uint8_t _secretRaw[kSecretSize] __attribute__((aligned(32)));
    };

public:
    FlashStore() : _raw(), _extraRaw(), _secretRaw() {}
};
#endif
