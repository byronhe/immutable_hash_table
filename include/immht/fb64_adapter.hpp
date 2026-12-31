#pragma once

#ifndef FLATBUFFERS_MAX_ALIGNMENT
#define FLATBUFFERS_MAX_ALIGNMENT 64
#endif

#include <cstddef>
#include <cstdint>
#include <span>

#include "flatbuffers/flatbuffer_builder.h"
#include "flatbuffers/vector.h"
#include "flatbuffers/verifier.h"

static_assert(FLATBUFFERS_MAX_ALIGNMENT >= 64,
              "Define FLATBUFFERS_MAX_ALIGNMENT=64 before including flatbuffers headers");

namespace immht {
namespace fb64 {

/// Serializes a byte span into a 64-bit FlatBuffers Vector64 aligned relative to the buffer base.
[[nodiscard]] inline flatbuffers::Offset64<flatbuffers::Vector64<uint8_t>> CreateAlignedVector64(
    flatbuffers::FlatBufferBuilder64& fbb, std::span<const std::byte> data,
    size_t alignment = 64) {
    fbb.ForceVectorAlignment64(data.size(), sizeof(uint8_t), alignment);
    return fbb.CreateVector<uint8_t, flatbuffers::Offset64, flatbuffers::Vector64>(
        reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

/// Converts a serialized FlatBuffers Vector64<uint8_t>* into a zero-copy byte span for Attach().
[[nodiscard]] inline std::span<const std::byte> Vector64AsSpan(
    const flatbuffers::Vector64<uint8_t>* vec) noexcept {
    if (!vec) {
        return {};
    }
    return {reinterpret_cast<const std::byte*>(vec->data()), static_cast<size_t>(vec->size())};
}

/// Returns Verifier::Options configured with the 64-bit FlatBuffers size limit (>2GB).
[[nodiscard]] inline flatbuffers::Verifier::Options MakeVerifier64Options(
    bool assert_on_error = false) noexcept {
    flatbuffers::Verifier::Options opts;
    opts.max_size = FLATBUFFERS_MAX_64_BUFFER_SIZE;
    opts.assert = assert_on_error;
    return opts;
}

}  // namespace fb64
}  // namespace immht
