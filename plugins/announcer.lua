-- Announcer: sends a message to the whole network every few minutes.
-- Messages use MiniMessage, so links, gradients and hover text all work.

local cfg = lilac.config({
  enabled = true,
  interval = 300,          -- seconds between messages
  random = false,          -- false: in order; true: shuffled
  ["min-players"] = 1,     -- don't talk to an empty network
  prefix = "<dark_gray>[<gradient:#c084fc:#f0abfc>Lilac</gradient>]</dark_gray> ",
  messages = {
    "<gray>Welcome to the network! Type <white>/hub</white> to go back to the lobby.",
    "<gray>Need a friend? <white>/msg name text</white> works on every server.",
    "<gray>Found a cheater? Tell the staff, we're on it.",
  },
})

local i = 0

local function next_message()
  local list = cfg.messages
  if #list == 0 then return nil end
  if cfg.random then return list[math.random(#list)] end
  i = i % #list + 1
  return list[i]
end

if cfg.enabled then
  lilac.every(cfg.interval, function()
    if lilac.online() < cfg["min-players"] then return end
    local m = next_message()
    if m then lilac.broadcast(cfg.prefix .. m) end
  end)
end
