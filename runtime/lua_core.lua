local PbErr = {}
PbErr.__index = PbErr
PbErr.__tostring = function(e)
  if e.path ~= "" then return e.path .. ": " .. e.msg end
  return e.msg
end

local PB_MAX_DEPTH = 64

-- A reader over the frame's bytes (a Lua string); positions are in bits.
-- A reader with `src` set fetches its input from that source as it goes:
-- src:bytes(start, n) returns input bytes start..start + n - 1 (0-based) as a
-- string or raises, and src.page is how much a terminator scan reads at a
-- time. `size` is the input size in bytes.
local Reader = {}
Reader.__index = Reader

local function pb_reader(data)
  return setmetatable(
    { data = data, size = #data, pos = 0, limit = #data * 8, windows = 0, frames = {}, version = 0 }, Reader)
end

-- @versions{
-- The protocol version (`version`), or `latest` while none is set.
function Reader:version_or(latest)
  if self.version == 0 then return latest end
  return self.version
end

-- Decode as protocol version `v`, which must be in `min..latest`.
function Reader:set_version(v, min, latest)
  if v < min or v > latest then
    self:fail("constraint", string.format("version %d is not one of the versions %d..%d", v, min, latest))
  end
  self.version = v
end

-- Code a packet of version scope `s`: whether a scope was entered (for
-- leave_scope). A scope entered from another starts without a version,
-- unless it is the one an enclosing packet left (then its version again).
-- `scope` is the scope being coded plus 1 (0 before any); `scopes` the
-- stack of { scope left, its version }.
function Reader:enter_scope(s)
  s = s + 1
  local cur = self.scope or 0
  if cur == s then return false end
  local stack = self.scopes
  if not stack then stack = {}; self.scopes = stack end
  local v = self.version
  if cur ~= 0 then
    v = 0
    for i = #stack, 1, -1 do
      if stack[i][1] == s then v = stack[i][2]; break end
    end
  end
  stack[#stack + 1] = { cur, self.version }
  self.scope = s
  self.version = v
  return true
end

-- After that packet: back to the outer scope and its version.
function Reader:leave_scope(entered)
  if not entered then return end
  local stack = self.scopes
  local e = stack and stack[#stack]
  if e then
    stack[#stack] = nil
    self.scope = e[1]
    self.version = e[2]
  else
    self.scope = 0
  end
end
-- @versions}

function Reader:path()
  local out = {}
  for i, f in ipairs(self.frames) do
    if i == 1 then out[#out + 1] = f.packet end
    if f.field == "" then break end
    out[#out + 1] = "." .. f.field
    if f.index then out[#out + 1] = "[" .. f.index .. "]" end
  end
  return table.concat(out)
end

function Reader:fail(kind, msg)
  error(setmetatable({ kind = kind, msg = msg, path = self:path(), bit = self.pos }, PbErr), 0)
end

function Reader:remaining() return self.limit - self.pos end

-- Input bytes start..start + n - 1 (0-based), which `need` has checked exist.
function Reader:bytes(start, n)
  local src = self.src
  if not src then return self.data:sub(start + 1, start + n) end
  local ok, s = pcall(src.bytes, src, start, n)
  if not ok then self:fail("invalid", "cannot read the input: " .. tostring(s)) end
  return s
end

-- Where `term` first starts (0-based) in input bytes start..stop - 1, or nil.
function Reader:find(term, start, stop)
  local src = self.src
  if not src then
    local at = self.data:find(term, start + 1, true)
    if at and at - 1 + #term <= stop then return at - 1 end
    return nil
  end
  -- Page by page, so a long input is only read up to the terminator.
  local at = start
  while at < stop do
    local to = math.min((at // src.page + 1) * src.page + #term - 1, stop)
    local found = self:bytes(at, to - at):find(term, 1, true)
    if found then return at + found - 1 end
    if to == stop then break end
    at = to + 1 - #term
  end
  return nil
end
-- Whole bytes left before the end of the window or input (`remaining`).
function Reader:remaining_bytes() return (self.limit - self.pos) // 8 end

-- `bits` more bits are needed: incomplete at the end of the input, invalid
-- inside a window.
function Reader:short(bits, what)
  if self.windows == 0 then
    self:fail("incomplete", string.format("%s needs %d more bit(s), %d left", what, bits, self:remaining()))
  end
  self:fail("invalid", string.format("%s needs %d bit(s) but its window has %d left", what, bits, self:remaining()))
end

function Reader:need(bits)
  if bits < 0 or bits > self:remaining() then self:short(bits, "the field") end
end

function Reader:enter(packet)
  self.frames[#self.frames + 1] = { packet = packet, field = "" }
  if #self.frames > PB_MAX_DEPTH then
    self:fail("invalid", "packets nested more than " .. PB_MAX_DEPTH .. " deep")
  end
end

function Reader:leave() self.frames[#self.frames] = nil end

function Reader:at(field)
  local f = self.frames[#self.frames]
  f.field = field
  f.index = nil
end

function Reader:at_index(i) self.frames[#self.frames].index = i end

function Reader:push_limit(n)
  if n < 0 then self:fail("invalid", "negative size " .. n) end
  if n > self:remaining() // 8 then self:short(n * 8, "the window") end
  local saved = self.limit
  self.limit = self.pos + n * 8
  self.windows = self.windows + 1
  return saved
end

function Reader:pop_limit(saved, exact)
  if exact and self:remaining() > 0 then
    self:fail("invalid", self:remaining() .. " bit(s) left over in a field that must fill its size")
  end
  self.pos = self.limit
  self.limit = saved
  self.windows = self.windows - 1
end

function Reader:read_bits(width)
  self:need(width)
  local data, base = self.data, 0
  if self.src then
    base = self.pos >> 3
    data = self:bytes(base, ((self.pos + width + 7) >> 3) - base)
  end
  local v, left = 0, width
  while left > 0 do
    local byte = data:byte((self.pos >> 3) - base + 1)
    local off = self.pos & 7
    local take = math.min(8 - off, left)
    v = (v << take) | ((byte >> (8 - off - take)) & ((1 << take) - 1))
    self.pos = self.pos + take
    left = left - take
  end
  return v
end

function Reader:read_uint(n, little)
  self:need(n * 8)
  if self.pos & 7 ~= 0 then
    local v = 0
    for i = 0, n - 1 do
      local b = self:read_bits(8)
      if little then v = v | (b << (8 * i)) else v = (v << 8) | b end
    end
    return v
  end
  local data, start = self.data, (self.pos >> 3) + 1
  if self.src then data, start = self:bytes(start - 1, n), 1 end
  local v = 0
  for i = 0, n - 1 do
    local b = data:byte(start + i)
    if little then v = v | (b << (8 * i)) else v = (v << 8) | b end
  end
  self.pos = self.pos + n * 8
  return v
end

function Reader:read_bytes(n)
  self:need(n * 8)
  local s = self:bytes(self.pos >> 3, n)
  self.pos = self.pos + n * 8
  return s
end

-- An IEEE 754 half-precision value (float16 bits) as a float (exact).
local function pb_f16_to_f32(h)
  local sign = (h & 0x8000 ~= 0) and -1.0 or 1.0
  local e, f = (h >> 10) & 0x1f, h & 0x3ff
  if e == 0 then return sign * f * 2.0 ^ -24 end
  if e == 31 then
    if f == 0 then return sign * math.huge end
    return 0.0 / 0.0
  end
  return sign * (1024 + f) * 2.0 ^ (e - 25)
end

function Reader:read_float(width, little)
  if width == 16 then return pb_f16_to_f32(self:read_uint(2, little)) end
  local raw = self:read_bytes(width // 8)
  return (string.unpack((little and "<" or ">") .. (width == 32 and "f" or "d"), raw))
end

function Reader:skip_bits(bits)
  self:need(bits)
  self.pos = self.pos + bits
end

-- Validate a decoded element count against the data that is left.
function Reader:count(n, elem_bits)
  if n < 0 then self:fail("invalid", "negative length " .. n) end
  if elem_bits > 0 and n > self:remaining() // elem_bits then self:short(n * elem_bits, "length " .. n) end
  return n
end

function Reader:read_cstring()
  local start = self.pos >> 3
  local at = self:find("\0", start, self.limit >> 3)
  if not at then self:short(self:remaining() + 8, "the NUL-terminated string") end
  local s = self:bytes(start, at - start)
  self.pos = (at + 1) * 8
  return s
end

function Reader:read_until(term, optional)
  local start = self.pos >> 3
  local last = self.limit >> 3
  local at = self:find(term, start, last)
  if at then
    local s = self:bytes(start, at - start)
    self.pos = (at + #term) * 8
    return s
  end
  if not optional then self:short(self:remaining() + 8, "the terminated field") end
  local s = self:bytes(start, last - start)
  self.pos = self.limit
  return s
end

-- kind: 0 uleb128, 1 sleb128, 2 zigzag, 3 vlq, 4 quic, 5 varint15
function Reader:read_varint(kind)
  if kind == 5 then
    local first = self:read_uint(1, false)
    if first & 0x80 == 0 then return first end
    return ((first & 0x7f) << 8) | self:read_uint(1, false)
  end
  if kind == 4 then
    local first = self:read_uint(1, false)
    local n = 1 << (first >> 6)
    local v = first & 0x3f
    if n > 1 then v = (v << (8 * (n - 1))) | self:read_uint(n - 1, false) end
    return v
  end
  local v, shift = 0, 0
  while true do
    local b = self:read_uint(1, false)
    if kind == 3 then
      if (v >> 57) ~= 0 then self:fail("invalid", "the varint does not fit in 64 bits") end
      v = (v << 7) | (b & 0x7f)
    else
      local last_ok
      if kind == 1 then last_ok = (b & 0x7f) == 0 or (b & 0x7f) == 0x7f else last_ok = (b & 0x7e) == 0 end
      if shift >= 64 or (shift == 63 and ((b & 0x80) ~= 0 or not last_ok)) then
        self:fail("invalid", "the varint does not fit in 64 bits")
      end
      v = v | ((b & 0x7f) << shift)
    end
    shift = shift + 7
    if (b & 0x80) == 0 then
      if kind == 1 and shift < 64 and (b & 0x40) ~= 0 then v = v | (-1 << shift) end
      break
    end
  end
  if kind == 2 then v = (v >> 1) ~ (-(v & 1)) end
  return v
end

-- Text in encoding enc (0 UTF-8, 1 ASCII, 2 Latin-1, 3 UTF-16LE, 4 UTF-16BE)
-- as UTF-8; padded cuts it at the first NUL character.
function Reader:text(raw, enc, padded)
  if enc <= 2 then
    if padded then
      local nul = raw:find("\0", 1, true)
      if nul then raw = raw:sub(1, nul - 1) end
    end
    if enc == 0 then
      if not utf8.len(raw) then self:fail("text", "invalid UTF-8") end
      return raw
    end
    local out = {}
    for i = 1, #raw do
      local b = raw:byte(i)
      if enc == 1 and b >= 0x80 then self:fail("text", "invalid ASCII") end
      out[#out + 1] = utf8.char(b)
    end
    return table.concat(out)
  end
  if #raw % 2 ~= 0 then self:fail("text", "invalid UTF-16 (an odd number of bytes)") end
  local function unit(i)
    local a, b = raw:byte(i, i + 1)
    if enc == 3 then return a | (b << 8) end
    return (a << 8) | b
  end
  local out, i = {}, 1
  while i <= #raw do
    local u = unit(i)
    if u == 0 and padded then break end
    if u >= 0xD800 and u <= 0xDBFF and i + 3 <= #raw then
      local lo = unit(i + 2)
      if lo >= 0xDC00 and lo <= 0xDFFF then
        u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
        i = i + 2
      end
    end
    if u >= 0xD800 and u <= 0xDFFF then self:fail("text", "invalid UTF-16") end
    out[#out + 1] = utf8.char(u)
    i = i + 2
  end
  return table.concat(out)
end

-- Read `offset` bytes after bit `from` (the packet start, or 0 for the start
-- of the input) until jump_back; windows do not apply there.
function Reader:jump(from, offset)
  if offset < 0 or from % 8 ~= 0 or offset > self.size or from + offset * 8 > self.size * 8 then
    self:fail("invalid", "offset " .. offset .. " is past the end of the input")
  end
  local saved = { self.pos, self.limit, self.windows }
  self.pos, self.limit, self.windows = from + offset * 8, self.size * 8, 0
  return saved
end

function Reader:jump_back(saved)
  self.pos, self.limit, self.windows = saved[1], saved[2], saved[3]
end

-- CRC parameters by algorithm number: width, polynomial (reflected for
-- reflected CRCs), initial value, reflected, final XOR.
local PB_CRC = {
  [0] = { 8, 0x07, 0, false, 0 },
  { 16, 0xA001, 0, true, 0 },
  { 16, 0x1021, 0xFFFF, false, 0 },
  { 16, 0x1021, 0, false, 0 },
  { 16, 0x8408, 0, true, 0 },
  { 16, 0xA001, 0xFFFF, true, 0 },
  { 32, 0xEDB88320, 0xFFFFFFFF, true, 0xFFFFFFFF },
  { 32, 0x82F63B78, 0xFFFFFFFF, true, 0xFFFFFFFF },
}

-- Checksum `algo` of the input between two bit positions (whole bytes); the
-- bytes between hole_from and hole_to count as zero. From a source that
-- cannot be read, the checksum of zeros (which then fails to match).
-- 0-7: CRCs (PB_CRC), 8: Internet checksum, 9: Fletcher-16, 10: sum8,
-- 11: xor8, 12: sum16, 13: sum32_fold16, 14: Adler-32, 15: CRC-64/XZ.
function Reader:checksum(algo, from, to, hole_from, hole_to)
  local s, e, hs, he = from // 8, to // 8, hole_from // 8, hole_to // 8
  local data, base = self.data, 0
  if self.src then
    local ok, chunk = pcall(self.src.bytes, self.src, s, math.max(e - s, 0))
    data, base = ok and chunk or "", s
  end
  local function byte(i)
    if i >= hs and i < he then return 0 end
    return data:byte(i - base + 1) or 0
  end
  if algo < 8 then
    local width, poly, crc, reflected, xorout = table.unpack(PB_CRC[algo])
    local mask = (1 << width) - 1
    for i = s, e - 1 do
      local b = byte(i)
      if reflected then
        crc = crc ~ b
        for _ = 1, 8 do
          if crc & 1 ~= 0 then crc = (crc >> 1) ~ poly else crc = crc >> 1 end
        end
      else
        crc = crc ~ (b << (width - 8))
        for _ = 1, 8 do
          if crc & (1 << (width - 1)) ~= 0 then crc = ((crc << 1) ~ poly) & mask else crc = (crc << 1) & mask end
        end
      end
    end
    return (crc ~ xorout) & mask
  elseif algo == 8 then
    local total = 0
    for i = s, e - 1 do
      if (i - s) % 2 == 0 then total = total + (byte(i) << 8) else total = total + byte(i) end
    end
    while (total >> 16) ~= 0 do total = (total & 0xFFFF) + (total >> 16) end
    return (~total) & 0xFFFF
  elseif algo == 9 then
    local a, b = 0, 0
    for i = s, e - 1 do
      a = (a + byte(i)) % 255
      b = (b + a) % 255
    end
    return (b << 8) | a
  elseif algo == 10 then
    local total = 0
    for i = s, e - 1 do total = total + byte(i) end
    return total & 0xFF
  elseif algo == 12 then
    local total = 0
    for i = s, e - 1 do total = total + byte(i) end
    return total & 0xFFFF
  elseif algo == 13 then
    local total = 0
    for i = s, e - 1 do total = (total + (byte(i) << (8 * (3 - (i - s) % 4)))) & 0xFFFFFFFF end
    return ((total >> 16) + (total & 0xFFFF)) & 0xFFFF
  elseif algo == 14 then
    local a, b = 1, 0
    for i = s, e - 1 do
      a = (a + byte(i)) % 65521
      b = (b + a) % 65521
    end
    return (b << 16) | a
  elseif algo == 15 then
    -- CRC-64/XZ (`>>` is a logical shift on Lua integers).
    local crc = -1
    for i = s, e - 1 do
      crc = crc ~ byte(i)
      for _ = 1, 8 do
        if crc & 1 ~= 0 then crc = (crc >> 1) ~ 0xC96C5795D7870F42 else crc = crc >> 1 end
      end
    end
    return ~crc
  end
  local x = 0
  for i = s, e - 1 do x = x ~ byte(i) end
  return x
end

-- Expression helpers: 64-bit wrapping integers, as in every other runtime.
local function pb_div(a, b)
  if b == 0 then return 0 end
  if a == math.mininteger and b == -1 then return a end
  local q = a // b
  if q < 0 and q * b ~= a then q = q + 1 end
  return q
end

local function pb_mod(a, b)
  if b == 0 then return 0 end
  return math.fmod(a, b)
end

local function pb_shl(a, b)
  if b < 0 or b > 63 then return 0 end
  return a << b
end

local function pb_shr(a, b)
  if b < 0 then return 0 end
  if b > 63 then b = 63 end
  if a < 0 then return ~((~a) >> b) end
  return a >> b
end

local function pb_pow(a, b)
  if b < 0 then return 0 end
  local r = 1
  while b > 0 do
    if b & 1 == 1 then r = r * a end
    a = a * a
    b = b >> 1
  end
  return r
end

local function pb_fdiv(a, b) return a / b end

local function pb_sqrt(a)
  if a < 0 then return 0.0 / 0.0 end
  return math.sqrt(a)
end

local function pb_ftoi(v)
  if v ~= v then return 0 end
  if v >= 9.223372036854775807e18 then return math.maxinteger end
  if v <= -9.223372036854775808e18 then return math.mininteger end
  return math.tointeger(v < 0 and math.ceil(v) or math.floor(v))
end

local function pb_f32(v) return (string.unpack("<f", string.pack("<f", v))) end

local function pb_sext(v, width)
  if width < 64 and (v >> (width - 1)) & 1 == 1 then return v | (-1 << width) end
  return v
end

local function pb_trunc(v, width, signed)
  if width >= 64 then return v end
  v = v & ((1 << width) - 1)
  if signed then return pb_sext(v, width) end
  return v
end

local function pb_if(c, a, b)
  if c then return a end
  return b
end

-- Element i of an array (a table, or a string for byte arrays); 0 if out of range.
local function pb_at(seq, i)
  if i < 0 or i >= #seq then return 0 end
  if type(seq) == "string" then return seq:byte(i + 1) end
  return seq[i + 1]
end

local function pb_items(seq)
  if type(seq) == "string" then return { seq:byte(1, -1) } end
  return seq
end

local function pb_sum(seq)
  local t = 0
  for _, v in ipairs(pb_items(seq)) do t = t + v end
  return t
end

local function pb_prod(seq)
  local t = 1
  for _, v in ipairs(pb_items(seq)) do t = t * v end
  return t
end

local function pb_sumf(seq)
  local t = 0.0
  for _, v in ipairs(pb_items(seq)) do t = t + v end
  return t
end

local function pb_prodf(seq)
  local t = 1.0
  for _, v in ipairs(pb_items(seq)) do t = t * v end
  return t
end

local function pb_pad(offset, unit) return (unit - offset % unit) % unit end
