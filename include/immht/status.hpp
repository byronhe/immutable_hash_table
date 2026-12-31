#pragma once

#include <cstdint>
#include <optional>
#include <utility>

namespace immht {

/// Result codes for table building, validation, and attachment.
enum class StatusCode : uint8_t {
    kOk = 0,
    kInvalidArgument,
    kBufferTooSmall,
    kUnalignedBuffer,
    kBadMagic,
    kUnsupportedVersion,
    kMetadataMismatch,
    kChecksumMismatch,
    kCorruptLayout,
    kDuplicateKey,
    kBuildFailed,
};

/// Lightweight non-allocating operation status.
struct Status {
    StatusCode code = StatusCode::kOk;
    const char* message = "";

    [[nodiscard]] constexpr bool ok() const noexcept { return code == StatusCode::kOk; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return ok(); }

    static constexpr Status Ok() noexcept { return {}; }
    static constexpr Status Error(StatusCode c, const char* msg) noexcept { return Status{c, msg}; }
};

/// Lightweight outcome type holding either a value of type T or a Status error.
template <class T>
class StatusOr {
public:
    StatusOr(T value) noexcept(std::is_nothrow_move_constructible_v<T>)
        : value_(std::move(value)), status_(Status::Ok()) {}

    StatusOr(Status error) noexcept : value_(std::nullopt), status_(error) {}

    [[nodiscard]] bool ok() const noexcept { return status_.ok(); }
    [[nodiscard]] explicit operator bool() const noexcept { return ok(); }
    [[nodiscard]] const Status& status() const noexcept { return status_; }

    [[nodiscard]] T& value() & { return *value_; }
    [[nodiscard]] const T& value() const& { return *value_; }
    [[nodiscard]] T&& value() && { return std::move(*value_); }

private:
    std::optional<T> value_;
    Status status_;
};

}  // namespace immht
