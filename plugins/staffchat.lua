-- Staff chat: a private channel for staff across the whole network.
--   /sc <message>   send to staff
--   /sc             toggle: everything you type goes to staff chat
-- Staff also see when other staff join, leave or switch servers.

local cfg = lilac.config({
  permission = "lilac.staffchat",
  format = "<dark_gray>[<gradient:#c084fc:#f0abfc>Staff</gradient>]</dark_gray> <gray>{server}</gray> <white>{name}</white><dark_gray>:</dark_gray> <#e9d5ff>{message}",
  ["join-format"] = "<dark_gray>[<gradient:#c084fc:#f0abfc>Staff</gradient>]</dark_gray> <white>{name}</white> <green>joined</green> <gray>{server}",
  ["leave-format"] = "<dark_gray>[<gradient:#c084fc:#f0abfc>Staff</gradient>]</dark_gray> <white>{name}</white> <red>left",
  ["switch-format"] = "<dark_gray>[<gradient:#c084fc:#f0abfc>Staff</gradient>]</dark_gray> <white>{name}</white> <gray>{from} → {to}",
  ["staff-notices"] = true,
  prefix = "#", -- start a chat message with this to send it to staff chat; "" turns it off
})

local toggled = {}

local function fill(fmt, vars)
  return (fmt:gsub("{(%w+)}", function(k) return vars[k] or "" end))
end

local function send(sender, message)
  local line = fill(cfg.format, {
    server = sender.server or "console",
    name = sender.name,
    message = lilac.escape(message),
  })
  lilac.broadcast(line, cfg.permission)
  lilac.log(sender.name .. ": " .. message)
end

lilac.command({
  name = "staffchat",
  aliases = { "sc", "a" },
  permission = cfg.permission,
  run = function(sender, args)
    if #args == 0 then
      if sender.console then return lilac.log("Usage: sc <message>") end
      local key = string.lower(sender.name)
      toggled[key] = not toggled[key] or nil
      lilac.message(sender.name, toggled[key]
        and "<gray>Staff chat <green>on</green>: what you type now goes to staff."
        or "<gray>Staff chat <red>off</red>: you're back in normal chat.")
      return
    end
    send(sender, table.concat(args, " "))
  end,
})

lilac.on("chat", function(player, message)
  if not lilac.has_permission(player, cfg.permission) then return end
  local prefix = cfg.prefix or ""
  if prefix ~= "" and message:sub(1, #prefix) == prefix and #message > #prefix then
    send(player, message:sub(#prefix + 1):match("^%s*(.-)$"))
    return false
  end
  if toggled[string.lower(player.name)] then
    send(player, message)
    return false
  end
end)

local function notice(fmt, vars)
  if cfg["staff-notices"] then lilac.broadcast(fill(fmt, vars), cfg.permission) end
end

lilac.on("join", function(player)
  if lilac.has_permission(player, cfg.permission) then
    notice(cfg["join-format"], { name = player.name, server = player.server })
  end
end)

lilac.on("leave", function(player)
  toggled[string.lower(player.name)] = nil
  if lilac.has_permission(player, cfg.permission) then
    notice(cfg["leave-format"], { name = player.name })
  end
end)

lilac.on("switch", function(player, from, to)
  if from and lilac.has_permission(player, cfg.permission) then
    notice(cfg["switch-format"], { name = player.name, from = from, to = to })
  end
end)
