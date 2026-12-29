"""Cấu trúc dữ liệu Reverse-Domain Trie (O(k) theo số nhãn tên miền)
phục vụ phân loại 6 nhóm nội dung (>= 200 tên miền công khai an toàn),
chặn tên miền/tên miền con, chặn DoH và cưỡng chế SafeSearch.
"""
from __future__ import annotations

# 1. Điểm cuối DoH & Canary Domain (Trả về NXDOMAIN để trình duyệt tắt DoH)
DOH_CANARY_AND_ENDPOINTS: set[str] = {
    "use-application-dns.net",          # Mozilla Firefox DoH Canary
    "_dns.resolver.arpa",               # DDR (Discovery of Designated Resolvers)
    "dns.google",
    "dns.google.com",
    "8888.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "doh.opendns.com",
    "doh.cleanbrowsing.org",
    "dns.alidns.com",
    "doh.pub",
    "dns.mullvad.net",
    "doh.dns.sb",
    "dns.twnic.tw",
    "doh.applied-privacy.net",
}

# 2. Ánh xạ công cụ tìm kiếm sang CNAME + IPv4 SafeSearch
SAFESEARCH_MAP: dict[str, tuple[str, str]] = {
    "google.com": ("forcesafesearch.google.com", "216.239.38.120"),
    "www.google.com": ("forcesafesearch.google.com", "216.239.38.120"),
    "google.com.vn": ("forcesafesearch.google.com", "216.239.38.120"),
    "www.google.com.vn": ("forcesafesearch.google.com", "216.239.38.120"),
    "bing.com": ("strict.bing.com", "204.79.197.220"),
    "www.bing.com": ("strict.bing.com", "204.79.197.220"),
    "duckduckgo.com": ("safe.duckduckgo.com", "52.142.124.215"),
    "www.duckduckgo.com": ("safe.duckduckgo.com", "52.142.124.215"),
    "youtube.com": ("restrictmoderate.youtube.com", "216.239.38.119"),
    "www.youtube.com": ("restrictmoderate.youtube.com", "216.239.38.119"),
    "m.youtube.com": ("restrictmoderate.youtube.com", "216.239.38.119"),
}

# 3. Bộ dữ liệu phân loại tĩnh (>= 200 tên miền công khai, tuyệt đối an toàn)
DEFAULT_CATEGORY_DOMAINS: dict[str, list[str]] = {
    "education": [
        "hcmus.edu.vn", "fit.hcmus.edu.vn", "vnuhcm.edu.vn", "moet.gov.vn",
        "wikipedia.org", "wikimedia.org", "wiktionary.org", "khanacademy.org",
        "coursera.org", "edx.org", "udemy.com", "duolingo.com", "mit.edu",
        "stanford.edu", "harvard.edu", "archive.org", "scholar.google.com",
        "wolframalpha.com", "geogebra.org", "desmos.com", "brilliant.org",
        "codeforces.com", "leetcode.com", "hackerrank.com", "vnoi.info",
        "spoj.com", "atcoder.jp", "codechef.com", "cplusplus.com", "cppreference.com",
        "python.org", "docs.python.org", "w3schools.com", "mozilla.org",
        "developer.mozilla.org", "stackoverflow.com", "github.com", "gitlab.com",
        "vietjack.com", "loigiaihay.com", "hocmai.vn", "tuyensinh247.com",
        "violet.vn", "olm.vn", "azota.vn", "shub.edu.vn", "violympic.vn",
        "quizlet.com", "kahoot.it", "scratch.mit.edu", "code.org", "cambridge.org",
        "oxfordlearnersdictionaries.com", "britannica.com", "nationalgeographic.com",
    ],
    "social": [
        "facebook.com", "fb.com", "fbcdn.net", "messenger.com", "instagram.com",
        "threads.net", "tiktok.com", "tiktokv.com", "tiktokcdn.com", "douyin.com",
        "twitter.com", "x.com", "t.co", "twimg.com", "reddit.com", "redd.it",
        "discord.com", "discordapp.com", "discord.gg", "telegram.org", "t.me",
        "zalo.me", "chat.zalo.me", "snapchat.com", "pinterest.com", "linkedin.com",
        "tumblr.com", "weibo.com", "wechat.com", "line.me", "kakaocorp.com",
        "vk.com", "twitch.tv", "quora.com", "mastodon.social", "bsky.app",
        "whatsapp.com", "viber.com", "signal.org", "clubhouse.com", "bereal.com",
        "aminoapps.com", "ask.fm", "tagged.com", "meetup.com",
    ],
    "games": [
        "roblox.com", "rbxcdn.com", "steampowered.com", "steamcommunity.com",
        "steamstatic.com", "epicgames.com", "unrealengine.com", "riotgames.com",
        "leagueoflegends.com", "valorant.com", "playvalorant.com", "garena.vn",
        "garena.com", "zingplay.com", "vnggames.com", "minecraft.net",
        "mojang.com", "ea.com", "origin.com", "ubisoft.com", "blizzard.com",
        "battle.net", "genshin.hoyoverse.com", "hoyoverse.com", "mihoyo.com",
        "poki.com", "crazygames.com", "y8.com", "friv.com", "kizi.com",
        "miniclip.com", "itch.io", "gog.com", "chess.com", "lichess.org",
        "kongregate.com", "newgrounds.com", "curseforge.com", "nexusmods.com",
        "ign.com", "gamespot.com", "kotaku.com", "pcgamer.com", "rockstargames.com",
        "nintendo.com", "playstation.com", "xbox.com", "supercell.com",
        "pubg.com", "fortnite.com", "faceit.com", "op.gg",
    ],
    "entertainment": [
        "youtube.com", "youtu.be", "ytimg.com", "netflix.com", "nflxvideo.net",
        "spotify.com", "scdn.co", "soundcloud.com", "zingmp3.vn", "nhaccuatui.com",
        "fptplay.vn", "vieon.vn", "tv360.vn", "iq.com", "iqiyi.com",
        "wetv.vip", "bilibili.tv", "bilibili.com", "crunchyroll.com",
        "myanimelist.net", "9gag.com", "imgur.com", "giphy.com", "vimeo.com",
        "dailymotion.com", "disneyplus.com", "hulu.com", "primevideo.com",
        "kenh14.vn", "vnexpress.net", "tuoitre.vn", "thanhnien.vn", "dantri.com.vn",
        "imdb.com", "rottentomatoes.com", "letterboxd.com", "anilist.co",
        "webtoons.com", "wattpad.com", "deviantart.com", "artstation.com",
        "music.apple.com", "deezer.com", "tidal.com", "bandcamp.com",
    ],
    "inappropriate": [
        # Tên miền giả lập an toàn chuẩn RFC 2606 (.example / .test) cho kiểm thử học thuật
        "adult-test-block.example", "gambling-test-block.example",
        "violence-test-block.example", "phishing-test-block.example",
        "malware-test-block.example", "betting-demo.test", "casino-demo.test",
        "nsfw-canary.test", "restricted-content.test", "darkweb-gateway.test",
        "scam-demo-01.test", "scam-demo-02.test", "lottery-illegal.test",
        "poker-demo.test", "slots-demo.test", "unsafe-ads.test",
        "clickbait-danger.test", "unverified-proxy.test", "anonymous-vpn-bypass.test",
        "age-restricted-demo.example",
    ],
}

# Bộ 50 tên miền kiểm thử công khai an toàn (dùng cho benchmark & kiểm thử tỷ lệ chặn >= 95%)
PUBLIC_TEST_50_BLOCK_DOMAINS: list[str] = (
    DEFAULT_CATEGORY_DOMAINS["games"][:20]
    + DEFAULT_CATEGORY_DOMAINS["social"][:15]
    + DEFAULT_CATEGORY_DOMAINS["inappropriate"][:15]
)

# Bộ 20 tên miền giáo dục chuẩn (dùng kiểm thử 0% dương tính giả)
PUBLIC_TEST_20_EDU_DOMAINS: list[str] = DEFAULT_CATEGORY_DOMAINS["education"][:20]

# Bộ 60 tên miền kiểm thử theo đúng Phụ lục DoAn01.docx (20 Giáo dục, 10 Giải trí, 8 MXH, 7 Game, 5 DoH, 10 Mô phỏng chặn)
APPENDIX_60_TEST_DOMAINS: dict[str, list[str]] = {
    "education": DEFAULT_CATEGORY_DOMAINS["education"][:20],
    "entertainment": DEFAULT_CATEGORY_DOMAINS["entertainment"][:10],
    "social": DEFAULT_CATEGORY_DOMAINS["social"][:8],
    "games": DEFAULT_CATEGORY_DOMAINS["games"][:7],
    "doh_endpoints": [
        "use-application-dns.net",
        "dns.google",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "mozilla.cloudflare-dns.com",
    ],
    "simulated_block": DEFAULT_CATEGORY_DOMAINS["inappropriate"][:10],
}

_MULTI_PART_TLDS: set[str] = {
    "com.vn", "edu.vn", "gov.vn", "org.vn", "net.vn", "ac.vn",
    "co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "com.sg", "edu.sg", "com.tw",
}


def extract_second_level_domain(domain: str) -> str:
    """Chuẩn hóa về tên miền cấp hai (eTLD+1) theo yêu cầu mục F3 (không ghi URL đầy đủ hay subdomain sâu)."""
    clean = str(domain or "").strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return clean
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class TrieNode:
    __slots__ = ("children", "category", "is_custom_blocked")

    def __init__(self) -> None:
        self.children: dict[str, TrieNode] = {}
        self.category: str | None = None
        self.is_custom_blocked: bool = False


class ReverseDomainTrie:
    """Cây tiền tố đảo nhãn: 'sub.play.roblox.com' -> ['com', 'roblox', 'play', 'sub']."""

    def __init__(self) -> None:
        self.root = TrieNode()

    @staticmethod
    def _split_labels(domain: str) -> list[str]:
        clean = domain.strip().lower().lstrip("*.").rstrip(".")
        if not clean:
            return []
        return clean.split(".")[::-1]

    def insert(self, domain: str, *, category: str | None = None, custom_block: bool = False) -> None:
        labels = self._split_labels(domain)
        if not labels:
            return
        node = self.root
        for label in labels:
            nxt = node.children.get(label)
            if nxt is None:
                nxt = TrieNode()
                node.children[label] = nxt
            node = nxt
        if category:
            node.category = category
        if custom_block:
            node.is_custom_blocked = True

    def lookup(self, domain: str) -> tuple[bool, str]:
        """Trả về (is_custom_blocked, category).
        Hỗ trợ wildcard suffix matching: nếu 'roblox.com' bị chặn hoặc thuộc nhóm 'games',
        mọi tên miền con 'a.b.roblox.com' đều kế thừa thuộc tính đó.
        """
        labels = self._split_labels(domain)
        node = self.root
        matched_custom = False
        matched_cat = "uncategorized"

        for label in labels:
            nxt = node.children.get(label)
            if nxt is None:
                break
            node = nxt
            if node.is_custom_blocked:
                matched_custom = True
            if node.category is not None:
                matched_cat = node.category

        return matched_custom, matched_cat


def count_default_domains() -> int:
    return sum(len(v) for v in DEFAULT_CATEGORY_DOMAINS.values())


def build_default_trie(custom_blocked_domains: list[str] | None = None) -> ReverseDomainTrie:
    trie = ReverseDomainTrie()
    for cat, doms in DEFAULT_CATEGORY_DOMAINS.items():
        for d in doms:
            trie.insert(d, category=cat)
    for d in (custom_blocked_domains or []):
        trie.insert(d, custom_block=True)
    return trie
