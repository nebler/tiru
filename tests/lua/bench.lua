local function timeit(name, f)
  local best = math.huge; local r
  for k = 1, 3 do local t = os.clock(); r = f(); local d = os.clock() - t; if d < best then best = d end end
  print(string.format('{"lua":"%s","ms":%.1f,"r":"%s"}', name, best * 1000, tostring(r)))
end
timeit("intloop", function() local s = 0; for i = 1, 20000000 do s = s + (i % 7) * 3 ~ (i >> 3) end; return s end)
local function fib(n) if n < 2 then return n end; return fib(n - 1) + fib(n - 2) end
timeit("fib30", function() return fib(30) end)
timeit("tables", function() local t = {}; for i = 1, 300000 do t[i] = {i, tostring(i)} end; local c = 0; for i = 1, #t do c = c + #t[i][2] end; return c end)
timeit("strings", function() local parts = {}; for i = 1, 100000 do parts[#parts + 1] = string.format("%d:%s", i, string.rep("x", i % 5)) end; local s = table.concat(parts, ","); local n = 0; for w in string.gmatch(s, "%d+") do n = n + 1 end; return n end)
timeit("floats", function() local s = 0.0; for i = 1, 5000000 do s = s + math.sqrt(i) * 1.0001 / (i + 0.5) end; return math.floor(s) end)
