// ---- packet-builder runtime -------------------------------------------------
// Everything lives in `<package>::pb`, so two generated headers can share a
// translation unit. No exceptions are thrown: failures are `pb::Error` values
// held in `pb::Result<T>` / `pb::Status`, which never allocate (the path and
// message are fixed-size buffers). Decoding allocates nothing unless a value
// needs a `std::vector`; readers and span-backed writers never allocate.
#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

// @namespace
namespace pb {

/// Nested packets deeper than this are rejected.
inline constexpr std::size_t kMaxDepth = 64;
inline constexpr std::size_t kPathCapacity = 192;
inline constexpr std::size_t kMessageCapacity = 160;

using Bytes = std::span<const std::byte>;
using Mac = std::array<std::byte, 6>;

/// What went wrong while decoding or encoding.
enum class ErrorKind : std::uint8_t {
    /// The input ended before the packet did; `needed_bits` more would help.
    Incomplete,
    /// The data is malformed: a bad length, a missing terminator inside a
    /// window, nesting that is too deep, ...
    Invalid,
    /// A value does not fit in its field (or the output buffer).
    Range,
    /// A string is not valid text, or contains a NUL where none is allowed.
    Text,
    /// A length, derived field or checksum does not match the data.
    Mismatch,
    /// A value breaks a declared constraint.
    Constraint,
};

[[nodiscard]] constexpr std::string_view to_string(ErrorKind kind) noexcept {
    switch (kind) {
    case ErrorKind::Incomplete: return "incomplete";
    case ErrorKind::Invalid: return "invalid";
    case ErrorKind::Range: return "range";
    case ErrorKind::Text: return "text";
    case ErrorKind::Mismatch: return "mismatch";
    case ErrorKind::Constraint: return "constraint";
    }
    return "invalid";
}

/// A string of at most `N` characters stored inline; longer text is cut.
template <std::size_t N>
class FixedString {
public:
    constexpr FixedString& append(std::string_view text) noexcept {
        const std::size_t room = N - len_;
        const std::size_t n = text.size() < room ? text.size() : room;
        for (std::size_t i = 0; i < n; ++i) buf_[len_ + i] = text[i];
        len_ += n;
        return *this;
    }

    /// An integer in decimal.
    template <std::integral I>
    constexpr FixedString& append(I value) noexcept {
        std::array<char, 24> digits{};
        std::size_t k = 0;
        bool negative = false;
        unsigned long long u = 0;
        if constexpr (std::is_signed_v<I>) {
            negative = value < 0;
            u = negative ? 0ULL - static_cast<unsigned long long>(value) : static_cast<unsigned long long>(value);
        } else {
            u = static_cast<unsigned long long>(value);
        }
        do {
            digits[k++] = static_cast<char>('0' + u % 10);
            u /= 10;
        } while (u != 0);
        if (negative) append(std::string_view("-"));
        while (k > 0) append(std::string_view(&digits[--k], 1));
        return *this;
    }

    [[nodiscard]] constexpr std::string_view view() const noexcept { return {buf_.data(), len_}; }
    [[nodiscard]] constexpr bool empty() const noexcept { return len_ == 0; }

private:
    std::array<char, N> buf_{};
    std::size_t len_ = 0;
};

using Path = FixedString<kPathCapacity>;
using Message = FixedString<kMessageCapacity>;

/// A failure: its kind, where it happened (`Packet.field[index].field`),
/// the bit offset and, for `Incomplete`, how many more input bits would help.
struct Error {
    ErrorKind kind = ErrorKind::Invalid;
    std::size_t bit_offset = 0;
    std::size_t needed_bits = 0;
    Path path;
    Message message;

    /// `path: message (at bit N)`.
    [[nodiscard]] std::string to_string() const {
        std::string out;
        if (!path.empty()) {
            out.append(path.view()).append(": ");
        }
        out.append(message.view()).append(" (at bit ").append(std::to_string(bit_offset)).append(")");
        return out;
    }
};

/// Either a `T` or an `Error`; `*result` reads the value of a successful one.
template <class T>
class [[nodiscard]] Result {
public:
    constexpr Result(T value) noexcept(std::is_nothrow_move_constructible_v<T>)
        : v_(std::in_place_index<0>, std::move(value)) {}
    constexpr Result(Error error) noexcept : v_(std::in_place_index<1>, std::move(error)) {}

    [[nodiscard]] constexpr bool ok() const noexcept { return v_.index() == 0; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return ok(); }
    [[nodiscard]] constexpr T& operator*() & noexcept { return *std::get_if<0>(&v_); }
    [[nodiscard]] constexpr const T& operator*() const& noexcept { return *std::get_if<0>(&v_); }
    [[nodiscard]] constexpr T&& operator*() && noexcept { return std::move(*std::get_if<0>(&v_)); }
    [[nodiscard]] constexpr T* operator->() noexcept { return std::get_if<0>(&v_); }
    [[nodiscard]] constexpr const T* operator->() const noexcept { return std::get_if<0>(&v_); }
    /// The failure; only for a result that is not `ok()`.
    [[nodiscard]] constexpr const Error& error() const noexcept { return *std::get_if<1>(&v_); }

private:
    std::variant<T, Error> v_;
};

/// A result without a value.
template <>
class [[nodiscard]] Result<void> {
public:
    constexpr Result() noexcept = default;
    constexpr Result(Error error) noexcept : error_(std::move(error)) {}

    [[nodiscard]] constexpr bool ok() const noexcept { return !error_.has_value(); }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return ok(); }
    [[nodiscard]] constexpr const Error& error() const noexcept { return *error_; }

private:
    std::optional<Error> error_;
};

using Status = Result<void>;

/// A packet decoded from a buffer that may end mid-packet (`try_decode`).
template <class T>
struct Done {
    T value;
    /// The bytes it took.
    std::size_t used;
};

/// At least `needed` more bytes are required.
struct Incomplete {
    std::size_t needed;
};

template <class T>
using Progress = std::variant<Done<T>, Incomplete>;

/// A packet held out of line, because it would otherwise contain itself. It
/// copies deeply; an empty box reads as a default value.
template <class T>
class Box {
public:
    Box() noexcept = default;
    Box(T value) : p_(std::make_unique<T>(std::move(value))) {}
    Box(const Box& other) : p_(other.p_ ? std::make_unique<T>(*other.p_) : nullptr) {}
    Box(Box&&) noexcept = default;
    Box& operator=(const Box& other) {
        if (this != &other) p_ = other.p_ ? std::make_unique<T>(*other.p_) : nullptr;
        return *this;
    }
    Box& operator=(Box&&) noexcept = default;
    Box& operator=(T value) {
        p_ = std::make_unique<T>(std::move(value));
        return *this;
    }
    ~Box() = default;

    [[nodiscard]] const T& operator*() const {
        static const T empty{};
        return p_ ? *p_ : empty;
    }
    [[nodiscard]] const T* operator->() const { return &**this; }
    [[nodiscard]] T& operator*() {
        if (!p_) p_ = std::make_unique<T>();
        return *p_;
    }
    [[nodiscard]] T* operator->() { return &**this; }

private:
    std::unique_ptr<T> p_;
};

// ---- text and JSON helpers ----------------------------------------------------

/// The bytes of `text`.
[[nodiscard]] inline Bytes bytes_of(std::string_view text) noexcept {
    return std::as_bytes(std::span<const char>(text.data(), text.size()));
}

/// An owned copy of `data`.
[[nodiscard]] inline std::vector<std::byte> to_vector(Bytes data) {
    return std::vector<std::byte>(data.begin(), data.end());
}

/// A copy of `data` in a fixed-size array (`data` holds `N` bytes).
template <std::size_t N>
[[nodiscard]] std::array<std::byte, N> to_array(Bytes data) noexcept {
    std::array<std::byte, N> out{};
    std::copy_n(data.begin(), std::min(N, data.size()), out.begin());
    return out;
}

/// `data` up to its first NUL.
[[nodiscard]] inline Bytes until_nul(Bytes data) noexcept {
    for (std::size_t i = 0; i < data.size(); ++i) {
        if (data[i] == std::byte{0}) return data.first(i);
    }
    return data;
}

/// Whether `text` is well-formed UTF-8 (no overlong forms or surrogates).
[[nodiscard]] inline bool valid_utf8(Bytes text) noexcept {
    std::size_t i = 0;
    const std::size_t n = text.size();
    const auto at = [&](std::size_t k) { return static_cast<unsigned>(text[k]); };
    while (i < n) {
        const unsigned c = at(i);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t len = 0;
        unsigned lo = 0x80, hi = 0xbf;
        if (c >= 0xc2 && c <= 0xdf) {
            len = 2;
        } else if (c >= 0xe0 && c <= 0xef) {
            len = 3;
            if (c == 0xe0) lo = 0xa0;
            if (c == 0xed) hi = 0x9f;
        } else if (c >= 0xf0 && c <= 0xf4) {
            len = 4;
            if (c == 0xf0) lo = 0x90;
            if (c == 0xf4) hi = 0x8f;
        } else {
            return false;
        }
        if (i + len > n) return false;
        const unsigned second = at(i + 1);
        if (second < lo || second > hi) return false;
        for (std::size_t k = 2; k < len; ++k) {
            if ((at(i + k) & 0xc0) != 0x80) return false;
        }
        i += len;
    }
    return true;
}

/// Appends code point `cp` to `out` as UTF-8.
inline void push_utf8(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else {
        out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
}

/// The code points of well-formed UTF-8 `text`.
[[nodiscard]] inline std::vector<std::uint32_t> code_points(std::string_view text) {
    std::vector<std::uint32_t> out;
    for (std::size_t i = 0; i < text.size();) {
        const auto c = static_cast<unsigned char>(text[i]);
        const std::size_t len = c < 0x80 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
        std::uint32_t cp = len == 1 ? c : c & (0xffu >> (len + 1));
        for (std::size_t k = 1; k < len && i + k < text.size(); ++k) {
            cp = (cp << 6) | (static_cast<unsigned char>(text[i + k]) & 0x3f);
        }
        out.push_back(cp);
        i += len;
    }
    return out;
}

/// `"0a0b"`: bytes as a JSON string of hex digits (for `to_json`).
inline void json_hex(std::string& out, Bytes data) {
    static constexpr std::string_view digits = "0123456789abcdef";
    out.push_back('"');
    for (const std::byte b : data) {
        out.push_back(digits[static_cast<unsigned>(b) >> 4]);
        out.push_back(digits[static_cast<unsigned>(b) & 15]);
    }
    out.push_back('"');
}

/// A JSON string literal (for `to_json`).
inline void json_str(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        if (ch == '"' || ch == '\\') {
            out.push_back('\\');
            out.push_back(ch);
        } else if (c < 0x20) {
            std::array<char, 8> esc{};
            std::snprintf(esc.data(), esc.size(), "\\u%04x", static_cast<unsigned>(c));
            out.append(esc.data());
        } else {
            out.push_back(ch);
        }
    }
    out.push_back('"');
}

/// An integer as a JSON number.
template <std::integral I>
void json_int(std::string& out, I value) {
    std::array<char, 24> buf{};
    const auto end = std::to_chars(buf.data(), buf.data() + buf.size(), value).ptr;
    out.append(buf.data(), end);
}

/// A float as a JSON number (`null` when it is not finite).
inline void json_float(std::string& out, double value, int digits) {
    if (!std::isfinite(value)) {
        out.append("null");
        return;
    }
    std::array<char, 40> buf{};
    std::snprintf(buf.data(), buf.size(), "%.*g", digits, value);
    out.append(buf.data());
}

// ---- integer arithmetic of expressions ----------------------------------------
// Expressions compute in 64-bit two's complement: overflow wraps and a
// division by zero gives 0.

[[nodiscard]] constexpr std::int64_t wrap(std::uint64_t v) noexcept { return static_cast<std::int64_t>(v); }
[[nodiscard]] constexpr std::uint64_t bits(std::int64_t v) noexcept { return static_cast<std::uint64_t>(v); }
[[nodiscard]] constexpr std::int64_t wadd(std::int64_t a, std::int64_t b) noexcept { return wrap(bits(a) + bits(b)); }
[[nodiscard]] constexpr std::int64_t wsub(std::int64_t a, std::int64_t b) noexcept { return wrap(bits(a) - bits(b)); }
[[nodiscard]] constexpr std::int64_t wmul(std::int64_t a, std::int64_t b) noexcept { return wrap(bits(a) * bits(b)); }
[[nodiscard]] constexpr std::int64_t wneg(std::int64_t a) noexcept { return wrap(0 - bits(a)); }

[[nodiscard]] constexpr std::int64_t wdiv(std::int64_t a, std::int64_t b) noexcept {
    if (b == 0) return 0;
    if (b == -1) return wneg(a);
    return a / b;
}

[[nodiscard]] constexpr std::int64_t wmod(std::int64_t a, std::int64_t b) noexcept {
    if (b == 0 || b == -1) return 0;
    return a % b;
}

[[nodiscard]] constexpr std::int64_t wshl(std::int64_t a, std::int64_t b) noexcept {
    return (b >= 0 && b < 64) ? wrap(bits(a) << b) : 0;
}

[[nodiscard]] constexpr std::int64_t wshr(std::int64_t a, std::int64_t b) noexcept {
    if (b < 0) return 0;
    return a >> (b > 63 ? 63 : b);
}

[[nodiscard]] constexpr std::int64_t wpow(std::int64_t base, std::int64_t exp) noexcept {
    if (exp < 0) return 0;
    std::int64_t acc = 1;
    auto e = static_cast<std::uint64_t>(exp);
    while (e > 0) {
        if ((e & 1) == 1) acc = wmul(acc, base);
        base = wmul(base, base);
        e >>= 1;
    }
    return acc;
}

/// The low `width` bits of `v`, sign-extended from bit `width - 1`.
[[nodiscard]] constexpr std::int64_t sext(std::uint64_t v, std::uint32_t width) noexcept {
    if (width >= 64) return wrap(v);
    if (((v >> (width - 1)) & 1) == 1) return wrap(v | (~std::uint64_t{0} << width));
    return wrap(v);
}

/// An IEEE 754 half-precision value (`float16`) as a float (exact).
[[nodiscard]] inline float f16_to_f32(std::uint64_t bits) noexcept {
    const auto h = static_cast<std::uint32_t>(bits & 0xffff);
    const float sign = (h & 0x8000) != 0 ? -1.0f : 1.0f;
    const std::uint32_t exp = (h >> 10) & 0x1f;
    const auto frac = static_cast<float>(h & 0x3ff);
    if (exp == 0) return sign * std::ldexp(frac, -24);
    if (exp == 31) return frac == 0.0f ? sign * std::numeric_limits<float>::infinity() : std::numeric_limits<float>::quiet_NaN();
    return sign * std::ldexp(1024.0f + frac, static_cast<int>(exp) - 25);
}

/// The half-precision bits of `f`, rounded to nearest, ties to even; too large
/// becomes infinity, too small (signed) zero, and every NaN 0x7e00.
[[nodiscard]] constexpr std::uint64_t f32_to_f16(float f) noexcept {
    const auto x = std::bit_cast<std::uint32_t>(f);
    const std::uint32_t sign = (x >> 16) & 0x8000;
    const auto e = static_cast<std::int32_t>((x >> 23) & 0xff);
    std::uint32_t m = x & 0x7fffff;
    if (e == 0xff) return m != 0 ? 0x7e00 : (sign | 0x7c00);
    const std::int32_t e16 = e - 112;
    if (e16 >= 31) return sign | 0x7c00;
    std::uint32_t half = 0, rem = 0, halfway = 0;
    if (e16 <= 0) {
        if (e16 < -10) return sign;
        const auto shift = static_cast<std::uint32_t>(14 - e16);
        m |= 0x800000;
        half = m >> shift;
        rem = m & ((std::uint32_t{1} << shift) - 1);
        halfway = std::uint32_t{1} << (shift - 1);
    } else {
        half = (static_cast<std::uint32_t>(e16) << 10) | (m >> 13);
        rem = m & 0x1fff;
        halfway = 0x1000;
    }
    if (rem > halfway || (rem == halfway && (half & 1) == 1)) ++half;
    return sign | half;
}

/// `v` cut to `width` bits (signed or unsigned), as a member's value.
[[nodiscard]] constexpr std::int64_t trunc(std::int64_t v, std::uint32_t width, bool is_signed) noexcept {
    if (width >= 64) return v;
    const std::uint64_t u = bits(v) & ((std::uint64_t{1} << width) - 1);
    return is_signed ? sext(u, width) : wrap(u);
}

/// Element `index` of `c` as an `R` (0 when out of range).
template <class R, class C>
[[nodiscard]] constexpr R elem(const C& c, std::int64_t index) noexcept {
    if (index < 0 || static_cast<std::uint64_t>(index) >= c.size()) return R{};
    return static_cast<R>(c[static_cast<std::size_t>(index)]);
}

/// The sum of the elements of `c` (wrapping for integers).
template <class R, class C>
[[nodiscard]] constexpr R sum(const C& c) noexcept {
    R acc{};
    for (const auto& v : c) {
        if constexpr (std::is_floating_point_v<R>) acc += static_cast<R>(v);
        else acc = wadd(acc, static_cast<R>(v));
    }
    return acc;
}

/// The product of the elements of `c` (wrapping for integers).
template <class R, class C>
[[nodiscard]] constexpr R product(const C& c) noexcept {
    R acc{1};
    for (const auto& v : c) {
        if constexpr (std::is_floating_point_v<R>) acc *= static_cast<R>(v);
        else acc = wmul(acc, static_cast<R>(v));
    }
    return acc;
}

/// Padding needed after `offset` bits to reach a multiple of `unit` bits.
[[nodiscard]] constexpr std::size_t pad(std::size_t offset, std::size_t unit) noexcept {
    return (unit - offset % unit) % unit;
}

[[nodiscard]] constexpr std::size_t saturating_mul(std::uint64_t a, std::uint64_t b) noexcept {
    if (a != 0 && b > std::numeric_limits<std::size_t>::max() / a) return std::numeric_limits<std::size_t>::max();
    return static_cast<std::size_t>(a * b);
}

// ---- checksums ----------------------------------------------------------------

struct CrcParams {
    std::uint32_t width;
    std::uint64_t poly;
    std::uint64_t init;
    bool reflected;
    std::uint64_t xor_out;
};

/// CRC parameters by algorithm number (reflected polynomials for reflected CRCs).
inline constexpr std::array<CrcParams, 8> kCrc{{
    {8, 0x07, 0, false, 0},                          // crc8 (CRC-8/SMBUS)
    {16, 0xa001, 0, true, 0},                        // crc16_arc
    {16, 0x1021, 0xffff, false, 0},                  // crc16_ccitt_false
    {16, 0x1021, 0, false, 0},                       // crc16_xmodem
    {16, 0x8408, 0, true, 0},                        // crc16_kermit
    {16, 0xa001, 0xffff, true, 0},                   // crc16_modbus
    {32, 0xedb88320, 0xffffffff, true, 0xffffffff},  // crc32 (CRC-32/ISO-HDLC)
    {32, 0x82f63b78, 0xffffffff, true, 0xffffffff},  // crc32c (CRC-32/ISCSI)
}};

/// Checksum `algo` of `buf[from..to]`, with `buf[hole_from..hole_to]` as
/// zeros. 8: Internet checksum (RFC 1071), 9: Fletcher-16, 10: sum8, 11: xor8,
/// 12: sum16, 13: sum32_fold16, 14: Adler-32, 15: CRC-64/XZ.
[[nodiscard]] inline std::uint64_t checksum_of(std::uint32_t algo, Bytes buf, std::size_t from, std::size_t to,
                                               std::size_t hole_from, std::size_t hole_to) noexcept {
    to = std::min(to, buf.size());
    const auto byte_at = [&](std::size_t i) -> std::uint64_t {
        return (i >= hole_from && i < hole_to) ? 0 : static_cast<std::uint64_t>(buf[i]);
    };
    if (algo <= 7) {
        const CrcParams& c = kCrc[algo];
        const std::uint64_t mask = (std::uint64_t{1} << c.width) - 1;
        std::uint64_t crc = c.init;
        for (std::size_t i = from; i < to; ++i) {
            const std::uint64_t b = byte_at(i);
            if (c.reflected) {
                crc ^= b;
                for (int k = 0; k < 8; ++k) crc = (crc & 1) != 0 ? (crc >> 1) ^ c.poly : crc >> 1;
            } else {
                crc ^= b << (c.width - 8);
                for (int k = 0; k < 8; ++k) {
                    crc = ((crc & (std::uint64_t{1} << (c.width - 1))) != 0 ? (crc << 1) ^ c.poly : crc << 1) & mask;
                }
            }
        }
        return (crc ^ c.xor_out) & mask;
    }
    std::uint64_t acc = 0;
    switch (algo) {
    case 8: {
        for (std::size_t i = from; i < to; ++i) acc += ((i - from) % 2 == 0) ? byte_at(i) << 8 : byte_at(i);
        while ((acc >> 16) != 0) acc = (acc & 0xffff) + (acc >> 16);
        return ~acc & 0xffff;
    }
    case 9: {
        std::uint64_t a = 0, b = 0;
        for (std::size_t i = from; i < to; ++i) {
            a = (a + byte_at(i)) % 255;
            b = (b + a) % 255;
        }
        return (b << 8) | a;
    }
    case 10:
        for (std::size_t i = from; i < to; ++i) acc = (acc + byte_at(i)) & 0xff;
        return acc;
    case 12:
        for (std::size_t i = from; i < to; ++i) acc = (acc + byte_at(i)) & 0xffff;
        return acc;
    case 13: {
        for (std::size_t i = from; i < to; ++i) acc = (acc + (byte_at(i) << (8 * (3 - (i - from) % 4)))) & 0xffffffff;
        return ((acc >> 16) + (acc & 0xffff)) & 0xffff;
    }
    case 14: {
        std::uint64_t a = 1, b = 0;
        for (std::size_t i = from; i < to; ++i) {
            a = (a + byte_at(i)) % 65521;
            b = (b + a) % 65521;
        }
        return (b << 16) | a;
    }
    case 15: {
        std::uint64_t crc = ~std::uint64_t{0};
        for (std::size_t i = from; i < to; ++i) {
            crc ^= byte_at(i);
            for (int k = 0; k < 8; ++k) crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xc96c5795d7870f42ULL : crc >> 1;
        }
        return ~crc;
    }
    default:
        for (std::size_t i = from; i < to; ++i) acc ^= byte_at(i);
        return acc;
    }
}

// ---- the trace: which packet, field and element is being coded -------------------

/// The packets being decoded or encoded, innermost last, each with the field
/// it is working on: the path reported in errors.
class Trace {
public:
    static constexpr std::size_t kNoIndex = std::numeric_limits<std::size_t>::max();

    /// Whether the nesting is still within `kMaxDepth`.
    [[nodiscard]] bool enter(const char* packet) noexcept {
        if (depth_ < kMaxDepth) frames_[depth_] = Frame{packet, "", kNoIndex};
        ++depth_;
        return depth_ <= kMaxDepth;
    }

    void leave() noexcept {
        if (depth_ > 0) --depth_;
    }

    void at(const char* field) noexcept {
        if (depth_ > 0 && depth_ <= kMaxDepth) frames_[depth_ - 1] = Frame{frames_[depth_ - 1].packet, field, kNoIndex};
    }

    void at_index(std::size_t index) noexcept {
        if (depth_ > 0 && depth_ <= kMaxDepth) frames_[depth_ - 1].index = index;
    }

    /// `Packet.field[index].field`.
    [[nodiscard]] Path path() const noexcept {
        Path out;
        const std::size_t n = std::min(depth_, kMaxDepth);
        if (n > 0) out.append(frames_[0].packet);
        for (std::size_t i = 0; i < n; ++i) {
            if (frames_[i].field[0] == '\0') break;
            out.append(".").append(frames_[i].field);
            if (frames_[i].index != kNoIndex) out.append("[").append(frames_[i].index).append("]");
        }
        return out;
    }

    // @versions{
    /// Enter version scope `s` while at `version`: whether a scope was
    /// entered (for `leave_scope`), and the version to code at in it. A
    /// scope entered from another starts without a version, unless it
    /// encloses this one already.
    [[nodiscard]] std::pair<bool, std::uint32_t> enter_scope(std::uint32_t s, std::uint32_t version) noexcept {
        s += 1;
        if (scope_ == s) return {false, version};
        std::uint32_t v = 0;
        if (scope_ == 0) {
            v = version;
        } else {
            for (std::size_t i = nscopes_; i > 0; --i) {
                if (scopes_[i - 1].scope == s) {
                    v = scopes_[i - 1].version;
                    break;
                }
            }
        }
        if (nscopes_ < kMaxDepth) scopes_[nscopes_++] = Scope{scope_, version};
        scope_ = s;
        return {true, v};
    }

    /// Back to the scope `enter_scope` left: its version.
    [[nodiscard]] std::uint32_t leave_scope(bool entered, std::uint32_t version) noexcept {
        if (!entered) return version;
        if (nscopes_ == 0) {
            scope_ = 0;
            return version;
        }
        const Scope back = scopes_[--nscopes_];
        scope_ = back.scope;
        return back.version;
    }
    // @versions}

private:
    struct Frame {
        const char* packet;
        const char* field;
        std::size_t index;
    };
    // @versions{
    struct Scope {
        std::uint32_t scope;
        std::uint32_t version;
    };
    // @versions}

    std::array<Frame, kMaxDepth> frames_{};
    std::size_t depth_ = 0;
    // @versions{
    std::uint32_t scope_ = 0;  // version scope being coded, plus 1 (0 before any)
    std::size_t nscopes_ = 0;
    std::array<Scope, kMaxDepth> scopes_{};  // the scopes left for it, and their versions
    // @versions}
};

/// Builds an error from text and numbers: `error(kind, "value ", 3, " is bad")`.
template <class... Parts>
[[nodiscard]] Error make_error(const Trace& trace, std::size_t bit_offset, ErrorKind kind, const Parts&... parts) noexcept {
    Error e;
    e.kind = kind;
    e.bit_offset = bit_offset;
    e.path = trace.path();
    (e.message.append(parts), ...);
    return e;
}

// @versions{
/// `v` if it is one of the versions `min..=latest`.
[[nodiscard]] constexpr bool version_ok(std::int64_t v, std::uint32_t min, std::uint32_t latest) noexcept {
    return v >= static_cast<std::int64_t>(min) && v <= static_cast<std::int64_t>(latest);
}
// @versions}

// ---- input read on demand --------------------------------------------------------

/// Input read on demand (a file, a stream that can seek): `size` bytes,
/// loaded a page at a time by `fetch(offset, buf)`, which fills `buf` with
/// the bytes at `offset` and returns null, or returns why it could not. Only
/// the pages a decode touches are fetched: fields a view skips are never
/// read. Pages stay loaded while the source lives, so borrowed (zero-copy)
/// values remain valid.
class Source {
public:
    using Fetch = std::function<const char*(std::uint64_t offset, std::span<std::byte> buf)>;

    Source(std::size_t size, std::size_t page, Fetch fetch)
        : buf_(size), loaded_((size + std::max<std::size_t>(page, 1) - 1) / std::max<std::size_t>(page, 1), false),
          page_(std::max<std::size_t>(page, 1)), fetch_(std::move(fetch)) {}

    /// A source reading `file` (which must stay open and be seekable).
    [[nodiscard]] static Result<Source> open(std::FILE* file) {
        if (file == nullptr || std::fseek(file, 0, SEEK_END) != 0) return Error{};
        const long end = std::ftell(file);
        if (end < 0) return Error{};
        return Source(static_cast<std::size_t>(end), 4096, [file](std::uint64_t at, std::span<std::byte> buf) -> const char* {
            if (std::fseek(file, static_cast<long>(at), SEEK_SET) != 0) return "cannot seek";
            return std::fread(buf.data(), 1, buf.size(), file) == buf.size() ? nullptr : "cannot read";
        });
    }

    [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }
    [[nodiscard]] std::size_t page() const noexcept { return page_; }

    /// Loads the pages holding bytes `start..start + n`; why it failed, or null.
    [[nodiscard]] const char* ensure(std::size_t start, std::size_t n) const noexcept {
        if (n == 0) return nullptr;
        for (std::size_t p = start / page_; p <= (start + n - 1) / page_; ++p) {
            if (loaded_[p]) continue;
            const std::size_t from = p * page_;
            const std::size_t to = std::min(from + page_, buf_.size());
            if (const char* why = fetch_(from, std::span<std::byte>(buf_.data() + from, to - from))) return why;
            loaded_[p] = true;
        }
        return nullptr;
    }

    /// The bytes `start..start + n`, which `ensure` has loaded.
    [[nodiscard]] Bytes view(std::size_t start, std::size_t n) const noexcept {
        return Bytes(buf_.data() + start, n);
    }

private:
    mutable std::vector<std::byte> buf_;
    mutable std::vector<bool> loaded_;
    std::size_t page_;
    Fetch fetch_;
};

// ---- the reader ---------------------------------------------------------------------

/// Reads integers of any bit width (MSB-first) and byte-aligned values.
class Reader {
public:
    /// Where a reader was before `jump`.
    struct Jump {
        std::size_t pos;
        std::size_t limit;
        std::size_t windows;
    };

    explicit Reader(Bytes data) noexcept : data_(data), len_(data.size()), limit_(data.size() * 8) {}

    /// A reader that fetches its input from `src` as it goes.
    explicit Reader(const Source& src) noexcept : src_(&src), len_(src.size()), limit_(src.size() * 8) {}

    // @versions{
    /// The protocol version (`version`), or `latest` while none is set.
    [[nodiscard]] std::int64_t version_or(std::uint32_t latest) const noexcept {
        return static_cast<std::int64_t>(version_ == 0 ? latest : version_);
    }

    /// Decode as protocol version `v`, which must be in `min..=latest`.
    [[nodiscard]] Status set_version(std::int64_t v, std::uint32_t min, std::uint32_t latest) noexcept {
        if (!version_ok(v, min, latest)) {
            return error(ErrorKind::Constraint, "version ", v, " is not one of the versions ", min, "..", latest);
        }
        version_ = static_cast<std::uint32_t>(v);
        return Status{};
    }

    /// Code a packet of version scope `s` (`Packet::version_scope`).
    [[nodiscard]] bool enter_scope(std::uint32_t s) noexcept {
        const auto [entered, v] = trace_.enter_scope(s, version_);
        version_ = v;
        return entered;
    }

    /// After that packet: back to the outer scope and its version.
    void leave_scope(bool entered) noexcept { version_ = trace_.leave_scope(entered, version_); }
    // @versions}

    [[nodiscard]] std::size_t position_bits() const noexcept { return pos_; }
    [[nodiscard]] std::size_t remaining_bits() const noexcept { return limit_ - pos_; }

    /// Whole bytes left before the end of the window or input (`remaining`).
    [[nodiscard]] std::int64_t remaining_bytes() const noexcept { return static_cast<std::int64_t>(remaining_bits() / 8); }

    template <class... Parts>
    [[nodiscard]] Error error(ErrorKind kind, const Parts&... parts) const noexcept {
        return make_error(trace_, pos_, kind, parts...);
    }

    [[nodiscard]] Status enter(const char* packet) noexcept {
        if (trace_.enter(packet)) return Status{};
        return error(ErrorKind::Invalid, "packets nested more than ", kMaxDepth, " deep");
    }

    void leave() noexcept { trace_.leave(); }
    void at(const char* field) noexcept { trace_.at(field); }
    void at_index(std::size_t index) noexcept { trace_.at_index(index); }

    /// Restrict reading to the next `bytes` bytes; returns the previous limit
    /// for `pop_limit`.
    [[nodiscard]] Result<std::size_t> push_limit(std::int64_t bytes) noexcept {
        if (bytes < 0) return error(ErrorKind::Invalid, "negative size ", bytes);
        const std::size_t bits = saturating_mul(static_cast<std::uint64_t>(bytes), 8);
        if (bits > remaining_bits()) return short_by(bits, "the window");
        const std::size_t saved = limit_;
        limit_ = pos_ + bits;
        ++windows_;
        return saved;
    }

    /// Skip what is left of the current window and restore `saved`; with
    /// `exact`, bytes left over are an error.
    [[nodiscard]] Status pop_limit(std::size_t saved, bool exact) noexcept {
        if (exact && remaining_bits() > 0) {
            return error(ErrorKind::Invalid, remaining_bits(), " bit(s) left over in a field that must fill its size");
        }
        pos_ = limit_;
        limit_ = saved;
        --windows_;
        return Status{};
    }

    /// Read from `offset` bytes after bit `from` (the packet start, or 0 for
    /// the start of the input) until `jump_back`; windows do not apply there.
    [[nodiscard]] Result<Jump> jump(std::size_t from, std::int64_t offset) noexcept {
        if (offset < 0 || from % 8 != 0) return error(ErrorKind::Invalid, "bad offset ", offset, " (from bit ", from, ")");
        const std::uint64_t target = saturating_mul(static_cast<std::uint64_t>(offset), 8) + static_cast<std::uint64_t>(from);
        if (target < from || target > static_cast<std::uint64_t>(len_) * 8) {
            return error(ErrorKind::Invalid, "offset ", offset, " is past the end of the input");
        }
        const Jump saved{pos_, limit_, windows_};
        pos_ = static_cast<std::size_t>(target);
        limit_ = len_ * 8;
        windows_ = 0;
        return saved;
    }

    /// Return to where `jump` left.
    void jump_back(const Jump& saved) noexcept {
        pos_ = saved.pos;
        limit_ = saved.limit;
        windows_ = saved.windows;
    }

    [[nodiscard]] Result<std::uint64_t> read_bits(std::uint32_t width) noexcept {
        if (auto s = need(width); !s) return s.error();
        const std::size_t first = pos_ >> 3;
        const auto data = bytes(first, (pos_ + width + 7) / 8 - first);
        if (!data) return data.error();
        std::uint64_t v = 0;
        std::uint32_t left = width;
        while (left > 0) {
            const auto byte = static_cast<unsigned>((*data)[(pos_ >> 3) - first]);
            const auto off = static_cast<std::uint32_t>(pos_ & 7);
            const std::uint32_t take = std::min(8 - off, left);
            const unsigned part = (byte >> (8 - off - take)) & ((1u << take) - 1);
            v = (v << take) | part;
            pos_ += take;
            left -= take;
        }
        return v;
    }

    [[nodiscard]] Result<std::uint64_t> read_uint(std::uint32_t nbytes, bool little) noexcept {
        if (auto s = need(static_cast<std::size_t>(nbytes) * 8); !s) return s.error();
        const auto data = bytes(pos_ >> 3, nbytes);
        if (!data) return data.error();
        std::uint64_t v = 0;
        for (std::uint32_t i = 0; i < nbytes; ++i) {
            const std::byte b = little ? (*data)[nbytes - 1 - i] : (*data)[i];
            v = (v << 8) | static_cast<std::uint64_t>(b);
        }
        pos_ += static_cast<std::size_t>(nbytes) * 8;
        return v;
    }

    /// The next `n` bytes, borrowed from the input.
    [[nodiscard]] Result<Bytes> read_slice(std::size_t n) noexcept {
        if (auto s = need(saturating_mul(n, 8)); !s) return s.error();
        const auto data = bytes(pos_ >> 3, n);
        if (!data) return data.error();
        pos_ += n * 8;
        return *data;
    }

    /// `n` bytes, where `n` is a decoded length (checked against what is left).
    [[nodiscard]] Result<Bytes> read_counted(std::int64_t n) noexcept {
        const auto count_ok = count(n, 8);
        if (!count_ok) return count_ok.error();
        return read_slice(*count_ok);
    }

    /// All the whole bytes that are left.
    [[nodiscard]] Result<Bytes> read_rest() noexcept { return read_slice(remaining_bits() / 8); }

    [[nodiscard]] Result<Mac> read_mac() noexcept {
        const auto b = read_slice(6);
        if (!b) return b.error();
        return to_array<6>(*b);
    }

    [[nodiscard]] Status skip_bits(std::size_t n) noexcept {
        if (auto s = need(n); !s) return s;
        pos_ += n;
        return Status{};
    }

    /// The bytes before a NUL, borrowed; the NUL is consumed.
    [[nodiscard]] Result<Bytes> read_cstring() noexcept {
        static constexpr std::array<std::byte, 1> nul{std::byte{0}};
        const std::size_t start = pos_ >> 3;
        const auto at = find(start, limit_ >> 3, nul);
        if (!at) return at.error();
        if (!*at) return short_by(remaining_bits() + 8, "the NUL-terminated string");
        const auto data = bytes(start, **at - start);
        if (!data) return data.error();
        pos_ = (**at + 1) * 8;
        return *data;
    }

    /// The bytes before `term`, borrowed; `term` is consumed. Without it: the
    /// rest of the input when `optional`, otherwise an error.
    [[nodiscard]] Result<Bytes> read_until(Bytes term, bool optional) noexcept {
        const std::size_t start = pos_ >> 3;
        const std::size_t end = limit_ >> 3;
        const auto at = find(start, end, term);
        if (!at) return at.error();
        if (*at) {
            const auto data = bytes(start, **at - start);
            if (!data) return data.error();
            pos_ = (**at + term.size()) * 8;
            return *data;
        }
        if (!optional) return short_by(remaining_bits() + 8, "the terminated field");
        const auto data = bytes(start, end - start);
        if (!data) return data.error();
        pos_ = limit_;
        return *data;
    }

    /// The bytes from byte `start` to the current position.
    [[nodiscard]] Result<Bytes> slice_since(std::size_t start) noexcept { return bytes(start, (pos_ >> 3) - start); }

    /// Validate a decoded element count against the data that is left.
    [[nodiscard]] Result<std::size_t> count(std::int64_t n, std::uint64_t elem_bits) noexcept {
        if (n < 0) return error(ErrorKind::Invalid, "negative length ", n);
        if (elem_bits > 0 && static_cast<std::uint64_t>(n) > remaining_bits() / elem_bits) {
            return short_by(saturating_mul(static_cast<std::uint64_t>(n), elem_bits), "length ", n);
        }
        return static_cast<std::size_t>(n);
    }

    /// UTF-8 text borrowed from `raw`; `padded` ends it at the first NUL.
    [[nodiscard]] Result<std::string_view> utf8_view(Bytes raw, bool padded) const noexcept {
        if (padded) raw = until_nul(raw);
        if (!valid_utf8(raw)) return error(ErrorKind::Text, "invalid UTF-8");
        return std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size());
    }

    /// Text in encoding `enc` (0 UTF-8, 1 ASCII, 2 Latin-1, 3 UTF-16LE,
    /// 4 UTF-16BE) as UTF-8; with `padded`, the text ends at the first NUL.
    [[nodiscard]] Result<std::string> text(Bytes raw, std::uint32_t enc, bool padded) const {
        if (enc == 3 || enc == 4) {
            if (raw.size() % 2 != 0) return error(ErrorKind::Text, "invalid UTF-16 (an odd number of bytes)");
            std::string out;
            for (std::size_t i = 0; i < raw.size(); i += 2) {
                const unsigned a = static_cast<unsigned>(raw[i]), b = static_cast<unsigned>(raw[i + 1]);
                const unsigned unit = enc == 3 ? (b << 8) | a : (a << 8) | b;
                if (padded && unit == 0) break;
                if (unit >= 0xd800 && unit < 0xdc00) {
                    if (i + 3 >= raw.size()) return error(ErrorKind::Text, "invalid UTF-16");
                    const unsigned c = static_cast<unsigned>(raw[i + 2]), d = static_cast<unsigned>(raw[i + 3]);
                    const unsigned low = enc == 3 ? (d << 8) | c : (c << 8) | d;
                    if (low < 0xdc00 || low >= 0xe000) return error(ErrorKind::Text, "invalid UTF-16");
                    push_utf8(out, 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00));
                    i += 2;
                } else if (unit >= 0xdc00 && unit < 0xe000) {
                    return error(ErrorKind::Text, "invalid UTF-16");
                } else {
                    push_utf8(out, unit);
                }
            }
            return out;
        }
        if (padded) raw = until_nul(raw);
        if (enc == 0) {
            if (!valid_utf8(raw)) return error(ErrorKind::Text, "invalid UTF-8");
            return std::string(reinterpret_cast<const char*>(raw.data()), raw.size());
        }
        std::string out;
        for (const std::byte b : raw) {
            if (enc == 1 && static_cast<unsigned>(b) >= 0x80) return error(ErrorKind::Text, "invalid ASCII");
            push_utf8(out, static_cast<unsigned>(b));
        }
        return out;
    }

    /// One variable-length integer (`kind`: 0 uleb128, 1 sleb128, 2 zigzag,
    /// 3 vlq, 4 quic, 5 varint15); signed kinds return the two's complement bits.
    [[nodiscard]] Result<std::uint64_t> read_varint(std::uint32_t kind) noexcept {
        const auto too_long = [this] { return error(ErrorKind::Invalid, "the varint does not fit in 64 bits"); };
        if (kind == 5) {
            const auto first = read_uint(1, false);
            if (!first) return first;
            if ((*first & 0x80) == 0) return *first;
            const auto second = read_uint(1, false);
            if (!second) return second;
            return ((*first & 0x7f) << 8) | *second;
        }
        if (kind == 4) {
            const auto first = read_uint(1, false);
            if (!first) return first;
            const std::uint32_t n = 1u << (*first >> 6);
            std::uint64_t v = *first & 0x3f;
            if (n > 1) {
                const auto rest = read_uint(n - 1, false);
                if (!rest) return rest;
                v = (v << (8 * (n - 1))) | *rest;
            }
            return v;
        }
        std::uint64_t v = 0;
        std::uint32_t shift = 0;
        for (;;) {
            const auto next = read_uint(1, false);
            if (!next) return next;
            const std::uint64_t b = *next;
            if (kind == 3) {
                if ((v >> 57) != 0) return too_long();
                v = (v << 7) | (b & 0x7f);
            } else {
                // The 10th byte holds bit 63 only (and, for sleb128, its sign).
                const bool last_ok = kind == 1 ? ((b & 0x7f) == 0 || (b & 0x7f) == 0x7f) : (b & 0x7e) == 0;
                if (shift >= 64 || (shift == 63 && ((b & 0x80) != 0 || !last_ok))) return too_long();
                v |= (b & 0x7f) << shift;
            }
            shift += 7;
            if ((b & 0x80) == 0) {
                if (kind == 1 && shift < 64 && (b & 0x40) != 0) v |= ~std::uint64_t{0} << shift;
                break;
            }
        }
        if (kind == 2) v = (v >> 1) ^ (0 - (v & 1));
        return v;
    }

    /// Checksum `algo` of the input between two bit positions (whole bytes);
    /// the bytes between `hole_from` and `hole_to` count as zero. From a
    /// source that cannot be read, the checksum of zeros (which then fails
    /// to match).
    [[nodiscard]] std::uint64_t checksum(std::uint32_t algo, std::size_t from, std::size_t to, std::size_t hole_from,
                                         std::size_t hole_to) const noexcept {
        if (src_ == nullptr) return checksum_of(algo, data_, from / 8, to / 8, hole_from / 8, hole_to / 8);
        const std::size_t base = from / 8;
        const std::size_t end = std::max(to / 8, base);
        const auto data = bytes(base, end - base);
        const auto hole = [&](std::size_t h) { return h / 8 > base ? h / 8 - base : 0; };
        if (data) return checksum_of(algo, *data, 0, end - base, hole(hole_from), hole(hole_to));
        const std::vector<std::byte> zeros(end - base);
        return checksum_of(algo, zeros, 0, end - base, hole(hole_from), hole(hole_to));
    }

private:
    /// Input bytes `start..start + n`, which `need` has checked exist.
    [[nodiscard]] Result<Bytes> bytes(std::size_t start, std::size_t n) const noexcept {
        if (src_ == nullptr) return data_.subspan(start, n);
        if (const char* why = src_->ensure(start, n)) return error(ErrorKind::Invalid, "cannot read the input: ", why);
        return src_->view(start, n);
    }

    /// Where `term` first starts in input bytes `start..end`, if it does.
    [[nodiscard]] Result<std::optional<std::size_t>> find(std::size_t start, std::size_t end, Bytes term) const noexcept {
        const std::size_t chunk = src_ == nullptr ? end - start : src_->page();
        std::size_t from = start;
        while (from < end) {
            const std::size_t to = src_ == nullptr ? end : std::min(((from / chunk) + 1) * chunk + term.size() - 1, end);
            const auto window = bytes(from, to - from);
            if (!window) return window.error();
            const auto hit = std::search(window->begin(), window->end(), term.begin(), term.end());
            if (hit != window->end()) return std::optional<std::size_t>(from + static_cast<std::size_t>(hit - window->begin()));
            if (to == end) break;
            from = to + 1 - term.size();
        }
        return std::optional<std::size_t>();
    }

    /// Whether reads stop at the real end of the input (not at a window).
    [[nodiscard]] bool at_top() const noexcept { return windows_ == 0; }

    /// `bits` more bits are needed than are left.
    template <class... What>
    [[nodiscard]] Error short_by(std::size_t bits, const What&... what) const noexcept {
        if (at_top()) {
            Error e = error(ErrorKind::Incomplete, "unexpected end of data: ", what..., " needs ", bits,
                            " more bit(s), ", remaining_bits(), " left");
            e.needed_bits = bits - remaining_bits();
            return e;
        }
        return error(ErrorKind::Invalid, what..., " needs ", bits, " bit(s) but its window has ", remaining_bits(), " left");
    }

    [[nodiscard]] Status need(std::size_t bits) const noexcept {
        if (bits > remaining_bits()) return short_by(bits, "the field");
        return Status{};
    }

    Bytes data_{};
    const Source* src_ = nullptr;
    std::size_t len_ = 0;    // input size in bytes
    std::size_t pos_ = 0;    // in bits
    std::size_t limit_ = 0;  // end of the readable data in bits (a window inside the input)
    std::size_t windows_ = 0;
    Trace trace_{};
    [[maybe_unused]] std::uint32_t version_ = 0;  // protocol version; 0 until set
};

// ---- the writers ----------------------------------------------------------------------

class GrowingWriter;

/// Builds output in a buffer the caller provides (no allocation): integers
/// may be written at any bit position. Running out of room is a `Range`
/// error, reported by the next check and by `status()` / `finish()`; nothing
/// is written past the end. `GrowingWriter` owns a buffer that grows.
class Writer {
public:
    explicit Writer(std::span<std::byte> out) noexcept : buf_(out.data()), cap_(out.size()) {}
    Writer(const Writer&) = delete;
    Writer& operator=(const Writer&) = delete;
    Writer(Writer&&) noexcept = default;
    Writer& operator=(Writer&&) noexcept = default;
    virtual ~Writer() = default;

    // @versions{
    /// The protocol version (`version`), or `latest` while none is set.
    [[nodiscard]] std::int64_t version_or(std::uint32_t latest) const noexcept {
        return static_cast<std::int64_t>(version_ == 0 ? latest : version_);
    }

    /// Encode as protocol version `v`, which must be in `min..=latest`.
    [[nodiscard]] Status set_version(std::int64_t v, std::uint32_t min, std::uint32_t latest) noexcept {
        if (!version_ok(v, min, latest)) {
            return error(ErrorKind::Constraint, "version ", v, " is not one of the versions ", min, "..", latest);
        }
        version_ = static_cast<std::uint32_t>(v);
        return Status{};
    }

    /// The version a value carries in-band: used unless one is set already.
    [[nodiscard]] Status adopt_version(std::int64_t v, std::uint32_t min, std::uint32_t latest) noexcept {
        return version_ == 0 ? set_version(v, min, latest) : Status{};
    }

    /// Code a packet of version scope `s` (`Packet::version_scope`).
    [[nodiscard]] bool enter_scope(std::uint32_t s) noexcept {
        const auto [entered, v] = trace_.enter_scope(s, version_);
        version_ = v;
        return entered;
    }

    /// After that packet: back to the outer scope and its version.
    void leave_scope(bool entered) noexcept { version_ = trace_.leave_scope(entered, version_); }
    // @versions}

    [[nodiscard]] std::size_t position_bits() const noexcept { return pos_; }

    /// The bytes written so far (valid until the next write).
    [[nodiscard]] Bytes bytes() const noexcept { return Bytes(buf_, len_); }

    /// Whether every write so far fitted in the buffer.
    [[nodiscard]] Status status() const noexcept {
        if (failed_) return *failed_;
        return Status{};
    }

    template <class... Parts>
    [[nodiscard]] Error error(ErrorKind kind, const Parts&... parts) const noexcept {
        return make_error(trace_, pos_, kind, parts...);
    }

    [[nodiscard]] Status enter(const char* packet) noexcept {
        if (trace_.enter(packet)) return Status{};
        return error(ErrorKind::Invalid, "packets nested more than ", kMaxDepth, " deep");
    }

    void leave() noexcept { trace_.leave(); }
    void at(const char* field) noexcept { trace_.at(field); }
    void at_index(std::size_t index) noexcept { trace_.at_index(index); }

    void write_bits(std::uint64_t value, std::uint32_t width) noexcept {
        std::uint32_t left = width;
        while (left > 0) {
            if ((pos_ & 7) == 0) {
                if (!room(1)) return;
                buf_[len_++] = std::byte{0};
            }
            const auto off = static_cast<std::uint32_t>(pos_ & 7);
            const std::uint32_t take = std::min(8 - off, left);
            const auto part = static_cast<unsigned>((value >> (left - take)) & ((std::uint64_t{1} << take) - 1));
            buf_[len_ - 1] |= static_cast<std::byte>(part << (8 - off - take));
            pos_ += take;
            left -= take;
        }
    }

    void write_uint(std::uint64_t value, std::uint32_t nbytes, bool little) noexcept {
        if (!room(nbytes)) return;
        for (std::uint32_t i = 0; i < nbytes; ++i) {
            const std::uint32_t shift = little ? 8 * i : 8 * (nbytes - 1 - i);
            buf_[len_++] = static_cast<std::byte>(value >> shift);
        }
        pos_ += static_cast<std::size_t>(nbytes) * 8;
    }

    void write_bytes(Bytes data) noexcept {
        if (data.empty() || !room(data.size())) return;
        std::memcpy(buf_ + len_, data.data(), data.size());
        len_ += data.size();
        pos_ += data.size() * 8;
    }

    void write_zero_bits(std::size_t n) noexcept {
        for (std::size_t i = 0; i < n / 32; ++i) write_bits(0, 32);
        write_bits(0, static_cast<std::uint32_t>(n % 32));
    }

    /// Write every placed packet (`at`) at its offset: past the end
    /// (zero-filling the gap), or over bytes that must already match. Encoders
    /// call it before the output is used.
    [[nodiscard]] Status finish() {
        if (failed_) return *failed_;
        std::stable_sort(placed_.begin(), placed_.end(), [](const Placed& a, const Placed& b) { return a.at < b.at; });
        for (const Placed& p : placed_) {
            if (len_ < p.at && !fill_to(p.at)) return *failed_;
            for (std::size_t i = 0; i < p.bytes.size(); ++i) {
                const std::size_t k = p.at + i;
                if (k < len_) {
                    if (buf_[k] != p.bytes[i]) {
                        Error e;
                        e.kind = ErrorKind::Mismatch;
                        e.bit_offset = k * 8;
                        e.path = p.path;
                        e.message.append("the packet placed at byte ").append(p.at).append(" does not match the bytes already there");
                        return e;
                    }
                } else {
                    if (!fill_to(k) || !room(1)) return *failed_;
                    buf_[len_++] = p.bytes[i];
                }
            }
        }
        placed_.clear();
        pos_ = len_ * 8;
        return Status{};
    }

    /// A writer for a packet placed `offset` bytes after bit `from` of this
    /// writer (the packet start), or after the start of the output (`root`).
    [[nodiscard]] Result<GrowingWriter> sub(std::size_t from, std::int64_t offset, bool root) const;

    /// Keep what `sub` wrote, for `finish`.
    void place(GrowingWriter&& sub);

    /// End a window of `size` bytes that started at bit `start`: the content
    /// must fit (and fill it when `exact`); the rest is zero-filled.
    [[nodiscard]] Status end_window(std::size_t start, std::int64_t size, bool exact) noexcept {
        const std::size_t used = pos_ - start;
        const std::size_t room_bits = saturating_mul(static_cast<std::uint64_t>(std::max<std::int64_t>(size, 0)), 8);
        if (size < 0 || used > room_bits) {
            return error(ErrorKind::Range, "the content takes ", used, " bit(s), more than its size of ", size, " byte(s)");
        }
        if (exact && used != room_bits) {
            return error(ErrorKind::Mismatch, "the content takes ", used, " bit(s) but must fill its ", size, " byte(s)");
        }
        write_zero_bits(room_bits - used);
        return status();
    }

    /// Overwrite `nbytes` bytes at bit position `at` (byte aligned).
    void patch_uint(std::size_t at, std::uint64_t value, std::uint32_t nbytes, bool little) noexcept {
        if (failed_ || at / 8 + nbytes > len_) return;
        for (std::uint32_t i = 0; i < nbytes; ++i) {
            const std::uint32_t shift = little ? 8 * i : 8 * (nbytes - 1 - i);
            buf_[at / 8 + i] = static_cast<std::byte>(value >> shift);
        }
    }

    /// Overwrite `width` bits at bit position `at`, MSB first.
    void patch_bits(std::size_t at, std::uint64_t value, std::uint32_t width) noexcept {
        if (failed_ || (at + width + 7) / 8 > len_) return;
        for (std::uint32_t i = 0; i < width; ++i) {
            const auto bit = static_cast<unsigned>((value >> (width - 1 - i)) & 1);
            const std::size_t byte = (at + i) / 8;
            const unsigned off = 7 - static_cast<unsigned>((at + i) % 8);
            buf_[byte] = static_cast<std::byte>((static_cast<unsigned>(buf_[byte]) & ~(1u << off)) | (bit << off));
        }
    }

    /// Checksum `algo` of the output between two bit positions (whole
    /// bytes); the bytes between `hole_from` and `hole_to` count as zero.
    [[nodiscard]] std::uint64_t checksum(std::uint32_t algo, std::size_t from, std::size_t to, std::size_t hole_from,
                                         std::size_t hole_to) const noexcept {
        return checksum_of(algo, bytes(), from / 8, to / 8, hole_from / 8, hole_to / 8);
    }

    /// One variable-length integer (see `Reader::read_varint`).
    [[nodiscard]] Status write_varint(std::uint32_t kind, std::uint64_t value) noexcept {
        switch (kind) {
        case 5:
            if (value > 0x7fff) return error(ErrorKind::Range, value, " does not fit in a varint15");
            if (value < 0x80) write_uint(value, 1, false);
            else write_uint(value | 0x8000, 2, false);
            break;
        case 4: {
            std::uint32_t n = 8;
            if (value <= 0x3f) n = 1;
            else if (value <= 0x3fff) n = 2;
            else if (value <= 0x3fffffff) n = 4;
            else if (value > 0x3fffffffffffffff) return error(ErrorKind::Range, value, " does not fit in a QUIC varint");
            write_uint(value | (static_cast<std::uint64_t>(std::countr_zero(n)) << (8 * n - 2)), n, false);
            break;
        }
        case 1: {
            auto v = static_cast<std::int64_t>(value);
            for (;;) {
                const std::uint64_t b = static_cast<std::uint64_t>(v) & 0x7f;
                v >>= 7;
                const bool done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
                write_uint(done ? b : (b | 0x80), 1, false);
                if (done) break;
            }
            break;
        }
        case 3: {
            std::array<std::uint64_t, 10> groups{};
            std::size_t n = 0;
            groups[n++] = value & 0x7f;
            for (std::uint64_t v = value >> 7; v != 0; v >>= 7) groups[n++] = (v & 0x7f) | 0x80;
            while (n > 0) write_uint(groups[--n], 1, false);
            break;
        }
        default: {
            std::uint64_t v = kind == 2 ? (value << 1) ^ static_cast<std::uint64_t>(static_cast<std::int64_t>(value) >> 63) : value;
            for (;;) {
                const std::uint64_t b = v & 0x7f;
                v >>= 7;
                write_uint(v != 0 ? (b | 0x80) : b, 1, false);
                if (v == 0) break;
            }
        }
        }
        return status();
    }

    /// The bytes of `s` in encoding `enc` (see `Reader::text`).
    [[nodiscard]] Result<std::vector<std::byte>> text(std::string_view s, std::uint32_t enc) const {
        if (!valid_utf8(bytes_of(s))) return error(ErrorKind::Text, "invalid UTF-8");
        std::vector<std::byte> out;
        if (enc == 0) return to_vector(bytes_of(s));
        for (const std::uint32_t cp : code_points(s)) {
            if (enc == 1 || enc == 2) {
                if (cp > (enc == 1 ? 0x7fu : 0xffu)) {
                    return error(ErrorKind::Text, "U+", cp, " is not ", enc == 1 ? "ASCII" : "Latin-1");
                }
                out.push_back(static_cast<std::byte>(cp));
                continue;
            }
            std::array<std::uint32_t, 2> units{cp, 0};
            std::size_t n = 1;
            if (cp >= 0x10000) {
                units = {0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff)};
                n = 2;
            }
            for (std::size_t i = 0; i < n; ++i) {
                const auto lo = static_cast<std::byte>(units[i] & 0xff), hi = static_cast<std::byte>(units[i] >> 8);
                out.push_back(enc == 3 ? lo : hi);
                out.push_back(enc == 3 ? hi : lo);
            }
        }
        return out;
    }

    /// UTF-8 text that is written as it is must be well-formed.
    [[nodiscard]] Status check_utf8(Bytes text) const noexcept {
        if (!valid_utf8(text)) return error(ErrorKind::Text, "invalid UTF-8");
        return status();
    }

    /// A terminated value must not contain its terminator.
    [[nodiscard]] Status check_no_term(Bytes data, Bytes term) const noexcept {
        if (std::search(data.begin(), data.end(), term.begin(), term.end()) != data.end()) {
            return error(ErrorKind::Invalid, "the value contains its terminator");
        }
        return status();
    }

    [[nodiscard]] Status check_fits(std::size_t len, std::int64_t size) const noexcept {
        if (size < 0 || len > static_cast<std::uint64_t>(size)) {
            return error(ErrorKind::Range, len, " byte(s) do not fit in ", size);
        }
        return status();
    }

    [[nodiscard]] Status check_no_nul(Bytes data) const noexcept {
        if (std::find(data.begin(), data.end(), std::byte{0}) != data.end()) {
            return error(ErrorKind::Text, "the string contains a NUL byte");
        }
        return status();
    }

    [[nodiscard]] Status check_len(std::size_t actual, std::int64_t expected) const noexcept {
        if (expected < 0 || actual != static_cast<std::uint64_t>(expected)) {
            return error(ErrorKind::Mismatch, actual, " element(s) but the length expression says ", expected);
        }
        return status();
    }

    [[nodiscard]] Status check_u(std::uint64_t v, std::uint32_t width) const noexcept {
        if (width < 64 && (v >> width) != 0) return error(ErrorKind::Range, "value ", v, " does not fit in ", width, " bit(s)");
        return status();
    }

    [[nodiscard]] Status check_i(std::int64_t v, std::uint32_t width) const noexcept {
        if (width < 64) {
            const std::int64_t lo = -(std::int64_t{1} << (width - 1));
            const std::int64_t hi = (std::int64_t{1} << (width - 1)) - 1;
            if (v < lo || v > hi) return error(ErrorKind::Range, "value ", v, " does not fit in ", width, " signed bit(s)");
        }
        return status();
    }

protected:
    /// Make room for `n` more bytes in the buffer: whether it succeeded.
    /// A fixed buffer cannot grow.
    virtual bool grow(std::size_t) { return false; }

    void rebind(std::byte* buf, std::size_t cap) noexcept {
        buf_ = buf;
        cap_ = cap;
    }

    void set_base(std::size_t base) noexcept { base_ = base; }

private:
    struct Placed {
        std::size_t at;
        std::vector<std::byte> bytes;
        Path path;
    };

    /// Whether `n` more bytes fit; if not, the writer fails.
    bool room(std::size_t n) noexcept {
        if (failed_) return false;
        if (n <= cap_ - len_ || (grow(len_ + n) && n <= cap_ - len_)) return true;
        Error e = error(ErrorKind::Range, "the output does not fit in the ", cap_, "-byte buffer");
        failed_ = std::move(e);
        return false;
    }

    /// Zero-fill the output up to byte `to`.
    bool fill_to(std::size_t to) noexcept {
        while (len_ < to) {
            if (!room(1)) return false;
            buf_[len_++] = std::byte{0};
        }
        return true;
    }

    std::byte* buf_;
    std::size_t cap_;
    std::size_t len_ = 0;  // bytes written
    std::size_t pos_ = 0;  // in bits
    Trace trace_{};
    /// Where the buffer goes in the output, in bits (non-zero for `sub` writers).
    std::size_t base_ = 0;
    /// Packets placed at an offset (`at`); `finish` writes them.
    std::vector<Placed> placed_;
    [[maybe_unused]] std::uint32_t version_ = 0;  // protocol version; 0 until set
    std::optional<Error> failed_;
};

/// A writer that owns its output and grows it as needed.
class GrowingWriter final : public Writer {
public:
    GrowingWriter() noexcept : Writer(std::span<std::byte>{}) {}
    GrowingWriter(GrowingWriter&& other) noexcept : Writer(std::move(other)), store_(std::move(other.store_)) {
        rebind(store_.data(), store_.size());
    }
    GrowingWriter& operator=(GrowingWriter&& other) noexcept {
        Writer::operator=(std::move(other));
        store_ = std::move(other.store_);
        rebind(store_.data(), store_.size());
        return *this;
    }
    ~GrowingWriter() override = default;

    /// The output, once the packet is encoded; the writer is empty after.
    [[nodiscard]] std::vector<std::byte> take() {
        std::vector<std::byte> out = std::move(store_);
        out.resize(bytes().size());
        store_.clear();
        rebind(nullptr, 0);
        return out;
    }

protected:
    bool grow(std::size_t need) override {
        store_.resize(std::max({need, store_.size() * 2, std::size_t{64}}));
        rebind(store_.data(), store_.size());
        return true;
    }

private:
    friend class Writer;
    std::vector<std::byte> store_;
};

inline Result<GrowingWriter> Writer::sub(std::size_t from, std::int64_t offset, bool root) const {
    const std::size_t start = root ? 0 : base_ + from;
    if (offset < 0 || start % 8 != 0) return error(ErrorKind::Range, "bad offset ", offset, " (from bit ", start, ")");
    GrowingWriter w;
    w.set_base(saturating_mul(static_cast<std::uint64_t>(offset), 8) + start);
    w.trace_ = trace_;
    w.version_ = version_;
    return Result<GrowingWriter>(std::move(w));
}

inline void Writer::place(GrowingWriter&& sub) {
    Writer& w = sub;
    placed_.push_back(Placed{w.base_ / 8, std::vector<std::byte>(w.buf_, w.buf_ + w.len_), trace_.path()});
    for (Placed& p : w.placed_) placed_.push_back(std::move(p));
    if (w.failed_ && !failed_) failed_ = std::move(w.failed_);
}

}  // namespace pb
