-- broader correctness script: strings, math, tables, closures, pcall/error, coroutines, formatting
local out = {}
local function p(...) local t = {...}; for i = 1, #t do t[i] = tostring(t[i]) end; out[#out + 1] = table.concat(t, "\t") end
p(string.format("%5.2f %e %g %a", math.pi, 12345.6789, 1e-7, 0.1), 1/3, 2^53, 10//3, -7 % 3, 7.5 % 2)
p(math.sin(1), math.cos(1), math.exp(1), math.log(10), math.sqrt(2), 2^0.5, math.fmod(7, 3), math.tointeger(3.0))
p(math.maxinteger, math.mininteger, math.maxinteger + 1 == math.mininteger, 1e308 * 10, -(0/0) ~= -(0/0), math.huge // 1)
p(("hello world"):upper(), ("abc"):rep(3, "-"), ("x=%d"):format(42), #("é"), ("hello"):byte(1, -1))
p(string.pack("<i4d", 7, 1.5):byte(1, -1))
p(tostring(1e15), tostring(1e16), tostring(0.1 + 0.2), tostring(-0.0), 255 // 1 | 0, 3 | 5, 3 ~ 5, ~0, 1 << 62, 1 << 63, 1 << 64)
local t = {}; for i = 1, 200 do t[i] = (i * 7919) % 211 end; table.sort(t); p(t[1], t[100], t[200], select("#", table.unpack(t, 1, 50)))
p(("the quick brown fox"):gsub("%w+", function(w) return w:reverse() end))
p(pcall(function() error({code = 42}) end))
p(pcall(function() local x = nil; return x.y end))
p(pcall(error, "boom", 0), select(2, pcall(string.rep)))
local ok, e = pcall(function() return pcall(function() error("inner") end), (function() error("outer", 0) end)() end); p(ok, e)
local co = coroutine.wrap(function(a) local s = 0; for i = 1, 5 do s = s + coroutine.yield(s + a) end; return s end)
p(co(1), co(2), co(3), co(4))
local function deep(n) if n == 0 then error("bottom", 0) end; return deep(n - 1) + 1 end
p(pcall(deep, 100))
p(xpcall(function() return 1 + nil end, function(m) return "handled: " .. tostring(m):gsub("^.-:%d+: ", "") end))
p(tostring(12345678901234567890), 0x7fffffffffffffff, string.format("%.14g", 2^63), math.ult(1, -1), string.format("%q", 1/3))
p(tonumber("0x1p4"), tonumber("  12  "), tonumber("1e1"), tonumber("z", 36), tonumber("7fffffffffffffff", 16), tonumber("1e400"))
local s = 0; for w in ("a1 b22 c333"):gmatch("%a(%d+)") do s = s + tonumber(w) end; p(s, os.time{year=2020, month=1, day=1, hour=0})
print(table.concat(out, "\n"))
