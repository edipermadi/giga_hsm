// Journalled storage in the last two 128 KB sectors of internal flash
// (0x081C0000-0x081FFFFF). Each save appends a record; the newest valid one
// wins, so losing power during a save keeps the previous state. The extra keys
// have the sector before those (0x081A0000) and are written only when created or
// encrypted. The AES and HMAC keys take turns in the two sectors before that
// (0x08160000): the new copy is written and checked before the old one is erased.
//
// Version 1 records hold keys in the clear, version 2 records hold encrypted keys
// and their seals. Moving from one to the other erases every version 1 copy, and
// changing the PIN or PUK erases every record that the old one could open.
#pragma once
#include "hsm_types.h"

namespace hsm {

class Flash {
public:
    static constexpr uint32_t kSectorSize = 128 * 1024;
    static constexpr uint32_t kUnit = 32; // programmed at once; addresses and lengths are multiples
    virtual ~Flash() {}
    // False when a write cut short by power loss has left the data unreadable.
    virtual bool read(void *out, uint32_t address, size_t len) = 0;
    virtual bool program(const void *data, uint32_t address, size_t len) = 0;
    virtual bool erase(uint32_t sectorAddress) = 0;
};

namespace flash_layout {
struct Header {
    uint32_t magic;
    uint32_t version;
    uint32_t sequence;
    uint32_t crc; // over sequence and everything after the header
};
struct Record {
    Header h;
    CardState state;
    CardSeals seals; // from version 2, like the other seals
};
struct ExtraRecord {
    Header h;
    ExtraKeys keys;
    ExtraSeals seals;
};
struct SecretRecord {
    Header h;
    SecretTable keys;
    SecretSeals seals;
};
constexpr uint32_t roundUp(size_t n) { return (uint32_t)((n + Flash::kUnit - 1) & ~(size_t)(Flash::kUnit - 1)); }
// Bytes after the header
constexpr size_t stateLen(uint32_t v) { return v == 1 ? sizeof(CardState) : sizeof(Record) - sizeof(Header); }
constexpr size_t extraLen(uint32_t v) { return v == 1 ? sizeof(ExtraKeys) : sizeof(ExtraRecord) - sizeof(Header); }
constexpr size_t secretLen(uint32_t v) { return v == 1 ? sizeof(SecretTable) : sizeof(SecretRecord) - sizeof(Header); }
// Space in flash
constexpr uint32_t slotSize(uint32_t v) { return roundUp(sizeof(Header) + stateLen(v)); }
constexpr uint32_t extraSize(uint32_t v) { return roundUp(sizeof(Header) + extraLen(v)); }
constexpr uint32_t secretSize(uint32_t v) { return roundUp(sizeof(Header) + secretLen(v)); }
constexpr uint32_t larger(uint32_t a, uint32_t b) { return a > b ? a : b; }
} // namespace flash_layout

class FlashStore : public Store {
public:
    explicit FlashStore(Flash &flash) : _flash(flash), _raw(), _extraRaw(), _secretRaw() {}

    bool load(CardState &state, CardSeals &seals) override;
    bool save(const CardState &state, const CardSeals &seals) override;
    bool loadExtra(ExtraKeys &keys, ExtraSeals &seals) override;
    bool saveExtra(const ExtraKeys &keys, const ExtraSeals &seals) override;
    bool loadSecrets(SecretTable &keys, SecretSeals &seals) override;
    bool saveSecrets(const SecretTable &keys, const SecretSeals &seals, Progress progress) override;
    bool wipe(Progress progress) override;

    static constexpr uint32_t kSectorSize = Flash::kSectorSize;
    static constexpr uint32_t kBase = 0x081C0000;
    static constexpr uint32_t kExtraBase = kBase - kSectorSize;
    static constexpr uint32_t kSecretBase = kExtraBase - 2 * kSectorSize;
    static constexpr uint32_t kEnd = kBase + 2 * kSectorSize;

private:
    using Header = flash_layout::Header;
    static constexpr uint32_t slotSize(uint32_t version) { return flash_layout::slotSize(version); }
    // The most that is ever written to a sector for the AES and HMAC keys
    static constexpr uint32_t kSecretUsed = 
        flash_layout::larger(flash_layout::extraSize(2), flash_layout::secretSize(2));

    static uint32_t checksum(const Header &h, size_t len);
    static bool valid(const Header &h, uint32_t magic, uint32_t version, size_t len);

    uint32_t slotAddress(uint32_t sector, uint32_t slot) const {
        return kBase + sector * kSectorSize + slot * slotSize(_version);
    }
    static uint32_t secretAddress(uint32_t sector) { return kSecretBase + sector * kSectorSize; }
    bool readSlot(uint32_t sector, uint32_t slot);
    bool writeSlot(uint32_t sector, uint32_t slot);
    bool blank(uint32_t address, uint32_t len);
    bool readExtra(uint32_t address);
    bool writeExtra(uint32_t address, uint32_t version);
    bool readSecrets(uint32_t sector);
    bool clearSecrets(uint32_t sector);

    Flash &_flash;
    uint32_t _version = 1; // of the records in the journal
    uint32_t _sector = 1;
    uint32_t _nextSlot = kSectorSize; // full, so the first save erases and uses sector 0
    uint32_t _sequence = 0;
    uint32_t _generation = 0;
    uint32_t _secretSector = 1;
    uint32_t _secretSequence = 0;
    union {
        flash_layout::Record _record;
        uint8_t _raw[flash_layout::slotSize(2)] __attribute__((aligned(32)));
    };
    uint8_t _check[flash_layout::slotSize(2)] __attribute__((aligned(32)));
    union {
        flash_layout::ExtraRecord _extra;
        uint8_t _extraRaw[flash_layout::extraSize(2)] __attribute__((aligned(32)));
    };
    union {
        flash_layout::SecretRecord _secret;
        uint8_t _secretRaw[kSecretUsed] __attribute__((aligned(32)));
    };
};

} // namespace hsm
