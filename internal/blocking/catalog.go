package blocking

// Service is a site or an application blocked as a whole. Each domain also
// covers its sub-domains.
//
// Only domains that belong to the service are listed: a shared one (CDN,
// login or analytics of a whole group) would break something else, and the
// others are explained in Note. IDs are saved in the settings: never rename
// or reuse one.
type Service struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Domains  []string `json:"domains"`
	Note     string   `json:"note"` // French, "" = nothing to know
}

// Categories of services, in display order.
const (
	CatSocial    = "social"
	CatMessaging = "messaging"
	CatVideo     = "video"
	CatGames     = "games"
	CatAI        = "ai"
)

// Services is the catalogue.
var Services = []Service{
	{ID: "tiktok", Name: "TikTok", Category: CatSocial,
		Domains: []string{"tiktok.com", "tiktokv.com", "tiktokv.eu", "tiktokv.us", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com",
			"tiktokrow-cdn.com", "ttlivecdn.com", "musical.ly", "muscdn.com", "byteoversea.com", "ibytedtos.com", "ibyteimg.com"},
		Note: "Les autres applications de ByteDance (CapCut…) utilisent en partie les mêmes domaines."},
	{ID: "instagram", Name: "Instagram", Category: CatSocial,
		Domains: []string{"instagram.com", "cdninstagram.com", "ig.me", "instagr.am"},
		Note:    "Une partie des images passe par les domaines de Facebook, qui restent ouverts."},
	{ID: "facebook", Name: "Facebook et Messenger", Category: CatSocial,
		Domains: []string{"facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com", "fb.com", "fb.me", "fb.watch", "fb.gg", "messenger.com", "m.me"},
		Note:    "Bloque aussi le bouton « Se connecter avec Facebook » des autres sites et une partie des images d'Instagram."},
	{ID: "x", Name: "X (Twitter)", Category: CatSocial,
		Domains: []string{"x.com", "twitter.com", "t.co", "twimg.com", "twttr.com", "pscp.tv", "periscope.tv"},
		Note:    "Les liens courts t.co reçus ailleurs (e-mail, autres sites) ne s'ouvriront plus."},
	{ID: "snapchat", Name: "Snapchat", Category: CatSocial,
		Domains: []string{"snapchat.com", "sc-cdn.net", "sc-static.net", "sc-gw.com", "sc-jpl.com", "snapkit.com", "snapads.com", "snap-dev.net"}},
	{ID: "threads", Name: "Threads", Category: CatSocial, Domains: []string{"threads.com", "threads.net"}},
	{ID: "reddit", Name: "Reddit", Category: CatSocial,
		Domains: []string{"reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"}},
	{ID: "pinterest", Name: "Pinterest", Category: CatSocial,
		Domains: []string{"pinterest.com", "pinimg.com", "pin.it", "pinterest.fr", "pinterest.co.uk", "pinterest.de", "pinterest.es",
			"pinterest.it", "pinterest.ca", "pinterest.ch", "pinterest.at", "pinterest.pt"}},
	{ID: "bluesky", Name: "Bluesky", Category: CatSocial, Domains: []string{"bsky.app", "bsky.social", "bsky.network"}},
	{ID: "bereal", Name: "BeReal", Category: CatSocial, Domains: []string{"bereal.com", "bere.al"}},

	{ID: "whatsapp", Name: "WhatsApp", Category: CatMessaging, Domains: []string{"whatsapp.com", "whatsapp.net", "wa.me"}},
	{ID: "discord", Name: "Discord", Category: CatMessaging,
		Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discord.gift", "discord.gifts",
			"discord.new", "discord.dev", "discord.co", "discordcdn.com", "discordsays.com", "discord-activities.com", "discordactivities.com", "dis.gd"}},
	{ID: "telegram", Name: "Telegram", Category: CatMessaging,
		Domains: []string{"telegram.org", "telegram.me", "telegram.dog", "t.me", "telegra.ph", "telesco.pe", "telegram-cdn.org", "tdesktop.com", "tx.me"},
		Note:    "L'application se connecte aussi directement à des adresses IP : le blocage DNS seul peut ne pas suffire."},
	{ID: "signal", Name: "Signal", Category: CatMessaging, Domains: []string{"signal.org", "whispersystems.org"}},

	{ID: "youtube", Name: "YouTube", Category: CatVideo,
		Domains: []string{"youtube.com", "youtu.be", "youtube-nocookie.com", "youtubekids.com", "youtubei.googleapis.com", "youtube.googleapis.com",
			"youtube-ui.l.google.com", "googlevideo.com", "ytimg.com"},
		Note: "googlevideo.com sert aussi à lire les vidéos de Google Drive et Google Photos."},
	{ID: "netflix", Name: "Netflix", Category: CatVideo,
		Domains: []string{"netflix.com", "netflix.net", "nflxext.com", "nflximg.com", "nflximg.net", "nflxso.net", "nflxvideo.net", "nflxsearch.net"}},
	{ID: "twitch", Name: "Twitch", Category: CatVideo,
		Domains: []string{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net", "ext-twitch.tv"}},
	{ID: "disneyplus", Name: "Disney+", Category: CatVideo,
		Domains: []string{"disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com"},
		Note:    "Les autres services vidéo de Disney (ESPN, Hulu) utilisent en partie les mêmes domaines."},
	{ID: "primevideo", Name: "Prime Video", Category: CatVideo,
		Domains: []string{"primevideo.com", "amazonvideo.com", "aiv-cdn.net", "aiv-delivery.net", "pv-cdn.net", "atv-ps.amazon.com", "atv-ps-eu.amazon.com",
			"atv-ps-eu.amazon.co.uk", "atv-ext.amazon.com", "atv-ext-eu.amazon.com"},
		Note: "Le catalogue reste visible sur le site d'Amazon, qui n'est pas bloqué."},
	{ID: "dailymotion", Name: "Dailymotion", Category: CatVideo, Domains: []string{"dailymotion.com", "dmcdn.net", "dai.ly", "dm-event.net"},
		Note: "Bloque aussi les vidéos Dailymotion intégrées aux sites d'information."},
	{ID: "kick", Name: "Kick", Category: CatVideo, Domains: []string{"kick.com"}},
	{ID: "crunchyroll", Name: "Crunchyroll", Category: CatVideo, Domains: []string{"crunchyroll.com"}},
	{ID: "spotify", Name: "Spotify", Category: CatVideo,
		Domains: []string{"spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net", "spoti.fi", "pscdn.co"}},

	{ID: "roblox", Name: "Roblox", Category: CatGames,
		Domains: []string{"roblox.com", "rbxcdn.com", "rbx.com", "rbxcdn.net", "rbxinfra.com", "rbxinfra.net", "robloxcdn.com"}},
	{ID: "epic", Name: "Fortnite et Epic Games", Category: CatGames,
		Domains: []string{"epicgames.com", "epicgames.dev", "fortnite.com", "unrealengine.com"},
		Note:    "D'autres jeux utilisent les services en ligne d'Epic (epicgames.dev) : leur mode multijoueur peut s'arrêter."},
	{ID: "steam", Name: "Steam", Category: CatGames,
		Domains: []string{"steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "steamusercontent.com", "steamgames.com",
			"steam-chat.com", "steamserver.net", "steamdeck.com", "s.team", "steamcdn-a.akamaihd.net", "steamcommunity-a.akamaihd.net",
			"steamstore-a.akamaihd.net", "steamuserimages-a.akamaihd.net", "steamusercontent-a.akamaihd.net", "steamvideo-a.akamaihd.net",
			"steambroadcast.akamaized.net", "steampipe.akamaized.net"}},
	{ID: "minecraft", Name: "Minecraft", Category: CatGames, Domains: []string{"minecraft.net", "minecraftservices.com", "mojang.com"},
		Note: "Une partie déjà commencée sur un serveur continue."},
	{ID: "riot", Name: "League of Legends et Valorant", Category: CatGames,
		Domains: []string{"riotgames.com", "leagueoflegends.com", "playvalorant.com", "riotcdn.net", "riotcdn.com", "pvp.net", "rgpub.io"}},
	{ID: "supercell", Name: "Clash Royale et Brawl Stars", Category: CatGames,
		Domains: []string{"supercell.com", "clashofclans.com", "clashroyaleapp.com", "brawlstarsgame.com"},
		Note:    "Bloque aussi les autres jeux de Supercell (Clash of Clans, Hay Day)."},
	{ID: "ea", Name: "EA (FC, Sims, Apex)", Category: CatGames, Domains: []string{"ea.com", "eamobile.com", "easports.com", "origin.com"}},
	{ID: "playstation", Name: "PlayStation Network", Category: CatGames,
		Domains: []string{"playstation.com", "playstation.net", "sonyentertainmentnetwork.com", "gaikai.com", "playstation-cloud.com"},
		Note:    "La console ne peut plus se mettre à jour ni vérifier ses licences."},
	{ID: "xbox", Name: "Xbox", Category: CatGames, Domains: []string{"xbox.com", "xboxlive.com", "xboxservices.com", "gamepass.com"},
		Note: "Les jeux Microsoft sur PC (Minecraft compris) se connectent aussi par xboxlive.com."},
	{ID: "nintendo", Name: "Nintendo", Category: CatGames, Domains: []string{"nintendo.com", "nintendo.net", "nintendo.co.jp", "nintendowifi.net"},
		Note: "La console ne peut plus se mettre à jour."},

	{ID: "chatgpt", Name: "ChatGPT", Category: CatAI, Domains: []string{"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"},
		Note: "Bloque aussi l'API d'OpenAI, utilisée par d'autres applications."},
	{ID: "claude", Name: "Claude", Category: CatAI, Domains: []string{"claude.ai", "claude.com", "anthropic.com"},
		Note: "Bloque aussi l'API d'Anthropic, utilisée par d'autres applications."},
	{ID: "gemini", Name: "Gemini", Category: CatAI, Domains: []string{"gemini.google.com", "bard.google.com", "aistudio.google.com"},
		Note: "Les réponses de Gemini dans la recherche Google restent visibles."},
	{ID: "copilot", Name: "Microsoft Copilot", Category: CatAI, Domains: []string{"copilot.microsoft.com", "copilot.com", "copilot.cloud.microsoft"},
		Note: "Copilot intégré à Windows, Office et Bing peut continuer à répondre."},
	{ID: "deepseek", Name: "DeepSeek", Category: CatAI, Domains: []string{"deepseek.com"}},
	{ID: "perplexity", Name: "Perplexity", Category: CatAI, Domains: []string{"perplexity.ai"}},
	{ID: "mistral", Name: "Le Chat (Mistral)", Category: CatAI, Domains: []string{"mistral.ai"}},
	{ID: "grok", Name: "Grok", Category: CatAI, Domains: []string{"grok.com", "x.ai"}, Note: "Grok reste disponible dans X."},
	{ID: "characterai", Name: "Character.AI", Category: CatAI, Domains: []string{"character.ai"}},
}

// serviceByID and serviceByDomain index the catalogue (a domain belongs to
// one service only).
var serviceByID, serviceByDomain = func() (map[string]int, map[string]int) {
	ids, doms := map[string]int{}, map[string]int{}
	for i, s := range Services {
		ids[s.ID] = i
		for _, d := range s.Domains {
			doms[d] = i
		}
	}
	return ids, doms
}()
