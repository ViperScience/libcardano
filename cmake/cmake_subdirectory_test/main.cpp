// Links libcardano consumed through add_subdirectory and uses one public API.
#include <cardano/encodings.hpp>

#include <array>
#include <cstdint>
#include <string>

auto main() -> int {
    const auto bytes = std::array<std::uint8_t, 2>{0xde, 0xad};
    return cardano::BASE16::encode(bytes) == "dead" ? 0 : 1;
}
