-- DiscordLog: posts network events to a Discord channel through a webhook.
-- Paste your webhook address in plugins/discordlog.yml; empty means off.

local cfg = lilac.config({
  webhook = "",
  username = "Lilac",
  events = { join = true, leave = true, switch = false, kick = true },
})

if cfg.webhook == "" then
  lilac.log("No webhook set in discordlog.yml, so nothing is posted.")
  return
end

local function clean(s)
  -- Plain text, no Discord formatting or pings.
  return (lilac.strip(s):gsub("([*_~`|>\\])", "\\%1"))
end

local function post(text)
  lilac.http_post(cfg.webhook, {
    username = cfg.username,
    content = text,
    allowed_mentions = { parse = {} },
  })
end

if cfg.events.join then
  lilac.on("join", function(p)
    post(":green_circle: **" .. clean(p.name) .. "** joined `" .. clean(p.server or "?") .. "` (" .. p.version_name .. ")")
  end)
end
if cfg.events.leave then
  lilac.on("leave", function(p) post(":red_circle: **" .. clean(p.name) .. "** left") end)
end
if cfg.events.switch then
  lilac.on("switch", function(p, from, to)
    if from then post(":arrow_right: **" .. clean(p.name) .. "** " .. clean(from) .. " → " .. clean(to)) end
  end)
end
if cfg.events.kick then
  lilac.on("kick", function(p, server, reason)
    post(":boot: **" .. clean(p.name) .. "** was kicked from `" .. clean(server) .. "`: " .. clean(reason))
  end)
end
