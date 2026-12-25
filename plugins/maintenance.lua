-- Maintenance: close the network to everyone except staff and a whitelist.
--   /maintenance on|off|add <name>|remove <name>|list
-- On: new players are turned away, players already online without the
-- bypass permission are kicked, and the server list shows the maintenance MOTD.

local cfg = lilac.config({
  permission = "lilac.maintenance",
  bypass = "lilac.maintenance.bypass",
  ["kick-message"] = "<red><bold>Maintenance</bold></red>\n\n<gray>We're working on the network.\n<gray>Please check back soon!",
  motd = "<gradient:#ef4444:#f97316><bold>MAINTENANCE</bold></gradient>\n<gray>We'll be back soon.",
  ["version-text"] = "Maintenance",
})

local data = lilac.load()
data.whitelist = data.whitelist or {}
if data.enabled == nil then data.enabled = false end

local function allowed(player)
  if data.whitelist[string.lower(player.name)] then return true end
  return lilac.has_permission(player, cfg.bypass)
end

local function kick_everyone()
  for _, p in ipairs(lilac.players()) do
    if not allowed(p) then lilac.kick(p.name, cfg["kick-message"]) end
  end
end

-- Clients before 1.7.2 never get to "login". Nobody checked their names here,
-- so the whitelist doesn't count for them.
lilac.on("pre_login", function(player)
  if data.enabled and player.version == -1 then
    return cfg["kick-message"]
  end
end)

lilac.on("login", function(player)
  if data.enabled and not allowed(player) then
    return cfg["kick-message"]
  end
end)

lilac.on("ping", function(ping)
  if data.enabled then
    ping.motd = cfg.motd
    ping.version_name = cfg["version-text"]
    ping.version = -1 -- shows the text in red where the player count goes
    return ping
  end
end)

local P = "<gradient:#ef4444:#f97316>Maintenance</gradient> <dark_gray>»</dark_gray> "

lilac.command({
  name = "maintenance",
  aliases = { "mt" },
  permission = cfg.permission,
  run = function(sender, args)
    local sub = string.lower(args[1] or "")
    local who = sender.name
    if sub == "on" then
      data.enabled = true
      lilac.save(data)
      kick_everyone()
      lilac.log(who .. " turned maintenance on")
      lilac.message(who, P .. "<red>On.</red> <gray>Only staff and the whitelist can join.")
    elseif sub == "off" then
      data.enabled = false
      lilac.save(data)
      lilac.log(who .. " turned maintenance off")
      lilac.message(who, P .. "<green>Off.</green> <gray>Everyone can join again.")
    elseif (sub == "add" or sub == "remove") and args[2] then
      data.whitelist[string.lower(args[2])] = (sub == "add") or nil
      lilac.save(data)
      lilac.message(who, P .. "<gray>" .. (sub == "add" and "Added " or "Removed ") .. "<white>" .. lilac.escape(args[2]))
    elseif sub == "list" then
      local names = {}
      for n in pairs(data.whitelist) do names[#names + 1] = n end
      table.sort(names)
      lilac.message(who, P .. "<gray>Whitelist (" .. #names .. "): <white>" .. (#names > 0 and table.concat(names, ", ") or "empty"))
    else
      lilac.message(who, P .. "<gray>Maintenance is " .. (data.enabled and "<red>on" or "<green>off")
        .. "<gray>. Use <white>/maintenance on|off|add|remove|list")
    end
  end,
  suggest = function(sender, args)
    if #args == 1 then return { "on", "off", "add", "remove", "list" } end
    if #args == 2 and string.lower(args[1]) == "add" then
      local v = {}
      for _, p in ipairs(lilac.players()) do v[#v + 1] = p.name end
      return v
    end
    if #args == 2 and string.lower(args[1]) == "remove" then
      local v = {}
      for n in pairs(data.whitelist) do v[#v + 1] = n end
      return v
    end
    return {}
  end,
})
