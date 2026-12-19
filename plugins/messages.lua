-- Network-wide private messages and presence.
--   /msg <player> <message>   (also /tell, /w, /whisper, /m)
--   /r <message>              reply to the last person who messaged you
--   /ignore <player>          stop (or start again) getting their messages
--   /find <player>            which server someone is on
--   /socialspy                see every private message (staff)
-- Optional join, leave and switch messages for the whole network.

local cfg = lilac.config({
  ["to-format"] = "<dark_gray>[<light_purple>me</light_purple> → <white>{to}</white>]</dark_gray> <gray>{message}",
  ["from-format"] = "<dark_gray>[<white>{from}</white> → <light_purple>me</light_purple>]</dark_gray> <gray>{message}",
  ["spy-format"] = "<dark_gray>[Spy] {from} → {to}:</dark_gray> <gray>{message}",
  ["spy-permission"] = "lilac.socialspy",
  ["find-permission"] = "",
  network = {
    join = false,
    leave = false,
    switch = false,
    ["join-format"] = "<dark_gray>[<green>+</green>]</dark_gray> <gray>{name}",
    ["leave-format"] = "<dark_gray>[<red>-</red>]</dark_gray> <gray>{name}",
    ["switch-format"] = "<dark_gray>[<aqua>»</aqua>]</dark_gray> <gray>{name} went to {to}",
  },
})

local data = lilac.load()
data.ignores = data.ignores or {}   -- ignores[player] = { [other] = true }
data.spies = data.spies or {}
local last = {}                      -- last[player] = name to /r to

local function key(n) return string.lower(n) end

local function fill(fmt, vars)
  return (fmt:gsub("{(%w+)}", function(k) return vars[k] or "" end))
end

local function online_names()
  local v = {}
  for _, p in ipairs(lilac.players()) do v[#v + 1] = p.name end
  return v
end

local function deliver(sender, target_name, text)
  local target = lilac.player(target_name)
  if not target then
    return lilac.message(sender.name, "<red>" .. lilac.escape(target_name) .. " is not online.")
  end
  if key(target.name) == key(sender.name) then
    return lilac.message(sender.name, "<gray>Talking to yourself?")
  end
  local ign = data.ignores[key(target.name)]
  local message = lilac.escape(text)
  lilac.message(sender.name, fill(cfg["to-format"], { to = target.name, message = message }))
  if not (ign and ign[key(sender.name)]) then
    lilac.message(target.name, fill(cfg["from-format"], { from = sender.name, message = message }))
    last[key(target.name)] = sender.name
  end
  last[key(sender.name)] = target.name
  local spy = fill(cfg["spy-format"], { from = sender.name, to = target.name, message = message })
  for _, p in ipairs(lilac.players()) do
    local k = key(p.name)
    if data.spies[k] and k ~= key(sender.name) and k ~= key(target.name)
        and lilac.has_permission(p, cfg["spy-permission"]) then
      lilac.message(p.name, spy)
    end
  end
end

lilac.command({
  name = "msg",
  aliases = { "tell", "w", "whisper", "m", "pm" },
  run = function(sender, args)
    if #args < 2 then return lilac.message(sender.name, "<gray>Usage: /msg <player> <message>") end
    deliver(sender, args[1], table.concat(args, " ", 2))
  end,
  suggest = function(sender, args)
    if #args == 1 then return online_names() end
    return {}
  end,
})

lilac.command({
  name = "r",
  aliases = { "reply" },
  run = function(sender, args)
    local to = last[key(sender.name)]
    if not to then return lilac.message(sender.name, "<gray>Nobody to reply to.") end
    if #args == 0 then return lilac.message(sender.name, "<gray>Usage: /r <message>") end
    deliver(sender, to, table.concat(args, " "))
  end,
})

lilac.command({
  name = "ignore",
  run = function(sender, args)
    if sender.console then return end
    local me = key(sender.name)
    data.ignores[me] = data.ignores[me] or {}
    if not args[1] then
      local v = {}
      for n in pairs(data.ignores[me]) do v[#v + 1] = n end
      table.sort(v)
      return lilac.message(sender.name, "<gray>Ignoring: <white>" .. (#v > 0 and table.concat(v, ", ") or "nobody"))
    end
    local other = key(args[1])
    if data.ignores[me][other] then
      data.ignores[me][other] = nil
      lilac.message(sender.name, "<gray>You'll get messages from <white>" .. lilac.escape(args[1]) .. "</white> again.")
    else
      data.ignores[me][other] = true
      lilac.message(sender.name, "<gray>Ignoring <white>" .. lilac.escape(args[1]) .. "</white>. Run it again to undo.")
    end
    lilac.save(data)
  end,
  suggest = function(sender, args)
    if #args == 1 then return online_names() end
    return {}
  end,
})

lilac.command({
  name = "find",
  permission = cfg["find-permission"] ~= "" and cfg["find-permission"] or nil,
  run = function(sender, args)
    if not args[1] then return lilac.message(sender.name, "<gray>Usage: /find <player>") end
    local p = lilac.player(args[1])
    if p then
      lilac.message(sender.name, "<white>" .. p.name .. "</white> <gray>is on <light_purple>" .. (p.server or "?"))
    else
      lilac.message(sender.name, "<red>" .. lilac.escape(args[1]) .. " is not online.")
    end
  end,
  suggest = function(sender, args)
    if #args == 1 then return online_names() end
    return {}
  end,
})

lilac.command({
  name = "socialspy",
  aliases = { "spy" },
  permission = cfg["spy-permission"],
  run = function(sender, args)
    local k = key(sender.name)
    data.spies[k] = not data.spies[k] or nil
    lilac.save(data)
    lilac.message(sender.name, "<gray>Social spy " .. (data.spies[k] and "<green>on" or "<red>off"))
  end,
})

lilac.on("join", function(player)
  if cfg.network.join then
    lilac.broadcast(fill(cfg.network["join-format"], { name = player.name, server = player.server }))
  end
end)

lilac.on("leave", function(player)
  last[key(player.name)] = nil
  if cfg.network.leave then
    lilac.broadcast(fill(cfg.network["leave-format"], { name = player.name }))
  end
end)

lilac.on("switch", function(player, from, to)
  if from and cfg.network.switch then
    lilac.broadcast(fill(cfg.network["switch-format"], { name = player.name, from = from, to = to }))
  end
end)
