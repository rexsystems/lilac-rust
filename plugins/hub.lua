-- Hub: /hub and /lobby send the player to the least busy lobby server.

local cfg = lilac.config({
  servers = { "lobby" },
  commands = { "hub", "lobby" },
  ["already-there"] = "<gray>You're already in the lobby.",
  ["no-lobby"] = "<red>No lobby is available right now.",
})

local function lobbies()
  local known = {}
  for _, s in ipairs(lilac.servers()) do known[s] = true end
  local v = {}
  for _, s in ipairs(cfg.servers) do
    if known[s] then v[#v + 1] = s end
  end
  return v
end

local names = cfg.commands
lilac.command({
  name = names[1] or "hub",
  aliases = { table.unpack(names, 2) },
  run = function(sender, args)
    if sender.console then return lilac.log("Only players can use this.") end
    local list = lobbies()
    for _, s in ipairs(list) do
      if s == sender.server then
        return lilac.message(sender.name, cfg["already-there"])
      end
    end
    local best, count = nil, math.huge
    for _, s in ipairs(list) do
      local n = #lilac.server_players(s)
      if n < count then best, count = s, n end
    end
    if not best then return lilac.message(sender.name, cfg["no-lobby"]) end
    lilac.connect(sender.name, best)
  end,
})
