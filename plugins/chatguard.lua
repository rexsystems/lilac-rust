-- ChatGuard: keeps chat clean on every server at once.
--   * spam: too many messages too fast, or the same message again
--   * caps: messages that are mostly CAPITAL LETTERS
--   * ads: IP addresses and other servers' domains
--   * words: a list of blocked words (matched inside other words too)
--   * command spam: too many commands too fast
-- Blocked messages never reach the server. Staff with the bypass permission
-- are never checked. Repeat offenders are kicked after `kick-after` blocks.

local cfg = lilac.config({
  bypass = "lilac.chatguard.bypass",
  spam = { enabled = true, ["min-delay"] = 1.0, ["max-per-10s"] = 6, ["block-repeats"] = true },
  caps = { enabled = true, ["min-length"] = 8, ["max-percent"] = 70 },
  ads = { enabled = true, ["allowed-domains"] = { "youtube.com", "youtu.be", "discord.gg/yourserver" } },
  words = { enabled = true, list = { "badword1", "badword2" } }, -- put your own list here
  commands = { enabled = true, ["max-per-10s"] = 10 },
  ["kick-after"] = 8,
  ["kick-message"] = "<red>Slow down! You were kicked for spamming.",
  ["notify-staff"] = "lilac.chatguard.notify",
  messages = {
    spam = "<red>Slow down a little.",
    repeats = "<red>You already said that.",
    caps = "<red>Please don't shout (too many capital letters).",
    ads = "<red>Advertising isn't allowed here.",
    words = "<red>Watch your language.",
    commands = "<red>You're sending commands too fast.",
  },
})

local state = {}   -- per player: last time, recent times, last message, strikes

local function st(player)
  local k = string.lower(player.name)
  state[k] = state[k] or { times = {}, cmds = {}, strikes = 0 }
  return state[k]
end

local function prune(list, now, window)
  local keep = {}
  for _, t in ipairs(list) do if now - t < window then keep[#keep + 1] = t end end
  return keep
end

local function normalize(s)
  s = string.lower(s)
  s = s:gsub("[%s%p_]", "")
  s = s:gsub("0", "o"):gsub("1", "i"):gsub("3", "e"):gsub("4", "a"):gsub("5", "s"):gsub("@", "a"):gsub("%$", "s")
  return s
end

local function is_ad(message)
  local lower = string.lower(message)
  if lower:find("%d+[%.,%s]+%d+[%.,%s]+%d+[%.,%s]+%d+") then return true end
  local known = { com = 1, net = 1, org = 1, ro = 1, eu = 1, gg = 1, io = 1, pl = 1, de = 1,
    uk = 1, us = 1, xyz = 1, club = 1, tk = 1, mc = 1, host = 1, online = 1 }
  for clean in lower:gmatch("[%w%-]+%.[%a][%w%-%.]*[%w/%-]*") do
    local tld = clean:match("%.(%a+)[^%.]*$") or clean:match("%.(%a+)")
    if tld and known[tld] then
      local ok = false
      for _, allowed in ipairs(cfg.ads["allowed-domains"]) do
        if clean:find(allowed, 1, true) then ok = true end
      end
      if not ok then return true end
    end
  end
  return false
end

local function block(player, why, message)
  local s = st(player)
  s.strikes = s.strikes + 1
  lilac.message(player.name, cfg.messages[why])
  if cfg["notify-staff"] ~= "" then
    lilac.broadcast("<dark_gray>[ChatGuard]</dark_gray> <gray>" .. player.name .. " (" .. why .. "):</gray> <dark_gray>"
      .. lilac.escape(message), cfg["notify-staff"])
  end
  if cfg["kick-after"] > 0 and s.strikes >= cfg["kick-after"] then
    s.strikes = 0
    lilac.kick(player.name, cfg["kick-message"])
  end
  return false
end

lilac.on("chat", function(player, message)
  if lilac.has_permission(player, cfg.bypass) then return end
  local s = st(player)
  local now = lilac.time()

  if cfg.spam.enabled then
    s.times = prune(s.times, now, 10)
    if s.last and now - s.last < cfg.spam["min-delay"] then return block(player, "spam", message) end
    if #s.times >= cfg.spam["max-per-10s"] then return block(player, "spam", message) end
    if cfg.spam["block-repeats"] and s.last_message and normalize(message) == s.last_message
        and now - (s.last or 0) < 30 then
      return block(player, "repeats", message)
    end
  end

  if cfg.caps.enabled and #message >= cfg.caps["min-length"] then
    local letters, upper = 0, 0
    for c in message:gmatch("%a") do
      letters = letters + 1
      if c:match("%u") then upper = upper + 1 end
    end
    if letters >= cfg.caps["min-length"] and upper * 100 / letters > cfg.caps["max-percent"] then
      return block(player, "caps", message)
    end
  end

  if cfg.ads.enabled and is_ad(message) then return block(player, "ads", message) end

  if cfg.words.enabled then
    local n = normalize(message)
    for _, w in ipairs(cfg.words.list) do
      if w ~= "" and n:find(normalize(w), 1, true) then return block(player, "words", message) end
    end
  end

  s.last = now
  s.last_message = normalize(message)
  s.times[#s.times + 1] = now
  if s.strikes > 0 then s.strikes = s.strikes - 0.25 end
end)

lilac.on("command", function(player, command)
  if not cfg.commands.enabled or lilac.has_permission(player, cfg.bypass) then return end
  local s = st(player)
  local now = lilac.time()
  s.cmds = prune(s.cmds, now, 10)
  if #s.cmds >= cfg.commands["max-per-10s"] then return block(player, "commands", "/" .. command) end
  s.cmds[#s.cmds + 1] = now
end)

lilac.on("leave", function(player)
  state[string.lower(player.name)] = nil
end)
