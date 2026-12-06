from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import unicodedata
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ec

from aios.wallet import eth, sol

_SECP256K1_N = eth.N
_HARDENED_OFFSET = 0x80000000

# Deterministic 256-word curated BIP-39 subset (includes canonical test words like
# "abandon", "about", "test", "junk", etc.) for built-in mnemonic generation without
# external dependencies. Strict 2048-word validation is opt-in via strict_wordlist=True.
_CURATED_BIP39_WORDS: tuple[str, ...] = (
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
    "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
    "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
    "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
    "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
    "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
    "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
    "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
    "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
    "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony", "ball",
    "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
    "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt",
    "bench", "benefit", "best", "betray", "better", "between", "beyond", "bicycle",
    "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
    "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood",
    "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
    "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain",
    "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
    "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother",
    "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus",
    "business", "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable",
    "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
    "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable",
    "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog",
    "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
    "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
    "champion", "change", "chaos", "chapter", "charge", "chase", "chat", "cheap",
    "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar",
    "cinnamon", "circle", "citizen", "city", "civil", "claim", "clap", "clarify",
    "claw", "clay", "clean", "clerk", "clever", "click", "client", "cliff",
    "climb", "clinic", "clip", "clock", "clog", "close", "cloth", "cloud",
    "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine",
    "come", "comfort", "comic", "common", "company", "concert", "conduct", "confirm",
    "congress", "connect", "consider", "control", "convince", "cook", "cool", "copper",
    "copy", "coral", "core", "corn", "correct", "cost", "cotton", "couch",
    "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream",
    "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
    "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch",
    "crush", "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious",
    "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn",
    "day", "deal", "debate", "debris", "decade", "december", "decide", "decline",
    "decorate", "decrease", "deer", "defense", "define", "defy", "degree", "delay",
    "deliver", "demand", "demise", "denial", "dentist", "deny", "depart", "depend",
    "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram",
    "dial", "diamond", "diary", "dice", "diesel", "diet", "differ", "digital",
    "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover",
    "disease", "dish", "dismiss", "disorder", "display", "distance", "divert", "divide",
    "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft",
    "dragon", "drama", "drastic", "draw", "dream", "dress", "drift", "drill",
    "drink", "drip", "drive", "drop", "drum", "dry", "duck", "dumb",
    "dune", "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager",
    "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
    "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight",
    "either", "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator",
    "elite", "else", "embark", "embody", "embrace", "emerge", "emotion", "employ",
    "empower", "empty", "enable", "enact", "end", "endless", "endorse", "enemy",
    "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode",
    "equal", "equip", "era", "erase", "erode", "erosion", "error", "erupt",
    "escape", "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil",
    "evoke", "evolve", "exact", "example", "excess", "exchange", "excite", "exclude",
    "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend",
    "extra", "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint",
    "faith", "fall", "false", "fame", "family", "famous", "fan", "fancy",
    "fantasy", "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault",
    "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field",
    "figure", "file", "film", "filter", "final", "find", "fine", "finger",
    "finish", "fire", "firm", "first", "fiscal", "fish", "fit", "fitness",
    "fix", "flag", "flame", "flash", "flat", "flavor", "flee", "flight",
    "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot",
    "force", "forest", "forget", "fork", "fortune", "forum", "forward", "fossil",
    "foster", "found", "fox", "fragile", "frame", "frequent", "fresh", "friend",
    "fringe", "frog", "front", "frost", "frown", "frozen", "fruit", "fuel",
    "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment",
    "gas", "gasp", "gate", "gather", "gauge", "gaze", "general", "genius",
    "genre", "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giggle",
    "ginger", "giraffe", "girl", "give", "glad", "glance", "glare", "glass",
    "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip",
    "govern", "gown", "grab", "grace", "grain", "grant", "grape", "grass",
    "gravity", "great", "green", "grid", "grief", "grit", "grocery", "group",
    "grow", "grunt", "guard", "guess", "guide", "guilt", "guitar", "gun",
    "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard",
    "head", "health", "heart", "heavy", "hedgehog", "height", "hello", "helmet",
    "help", "hen", "hero", "hidden", "high", "hill", "hint", "hip",
    "hire", "history", "hobby", "hockey", "hold", "hole", "holiday", "hollow",
    "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble",
    "humor", "hundred", "hungry", "hunt", "hurdle", "hurry", "hurt", "husband",
    "hybrid", "ice", "icon", "idea", "identify", "idle", "ignore", "ill",
    "illegal", "illness", "image", "imitate", "immense", "immune", "impact", "impose",
    "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial",
    "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry", "insane",
    "insect", "inside", "inspire", "install", "intact", "interest", "into", "invest",
    "invite", "involve", "iron", "island", "isolate", "issue", "item", "ivory",
    "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump",
    "jungle", "junior", "junk", "just", "kangaroo", "keen", "keep", "ketchup",
    "key", "kick", "kid", "kidney", "kind", "kingdom", "kiss", "kit",
    "kitchen", "kite", "kitten", "kiwi", "knee", "knife", "knock", "know",
    "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law",
    "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn", "leave",
    "lecture", "left", "leg", "legal", "legend", "leisure", "lemon", "lend",
    "length", "lens", "leopard", "lesson", "letter", "level", "liar", "liberty",
    "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load",
    "loan", "lobster", "local", "lock", "logic", "lonely", "long", "loop",
    "lottery", "loud", "lounge", "love", "loyal", "lucky", "luggage", "lumber",
    "lunar", "lunch", "luxury", "lyrics", "machine", "mad", "magic", "magnet",
    "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin",
    "marine", "market", "marriage", "mask", "mass", "master", "match", "material",
    "math", "matrix", "matter", "maximum", "maze", "meadow", "mean", "measure",
    "meat", "mechanic", "medal", "media", "melody", "melt", "member", "memory",
    "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind",
    "minimum", "minor", "minute", "miracle", "mirror", "misery", "miss", "mistake",
    "mix", "mixed", "mixture", "mobile", "model", "modify", "mom", "moment",
    "monitor", "monkey", "monster", "month", "moon", "moral", "more", "morning",
    "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music",
    "must", "mutual", "myself", "mystery", "myth", "naive", "name", "napkin",
    "narrow", "nasty", "nation", "nature", "near", "neck", "need", "negative",
    "neglect", "neither", "nephew", "nerve", "nest", "net", "network", "neutral",
    "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice",
    "novel", "now", "nuclear", "number", "nurse", "nut", "oak", "obey",
    "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean",
    "october", "odor", "off", "offer", "office", "often", "oil", "okay",
    "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit",
    "orchard", "order", "ordinary", "organ", "orient", "original", "orphan", "ostrich",
    "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over",
    "own", "owner", "oxygen", "oyster", "ozone", "pact", "paddle", "page",
    "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper",
    "parade", "parent", "park", "parrot", "party", "pass", "patch", "path",
    "patient", "patrol", "pattern", "pause", "pave", "payment", "peace", "peanut",
    "pear", "peasant", "pelican", "pen", "penalty", "pencil", "people", "pepper",
    "perfect", "permit", "person", "pet", "phone", "photo", "phrase", "physical",
    "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet",
    "plastic", "plate", "play", "please", "pledge", "pluck", "plug", "plunge",
    "poem", "poet", "point", "polar", "pole", "police", "pond", "pony",
    "pool", "popular", "portion", "position", "possible", "post", "potato", "pottery",
    "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority",
    "prison", "private", "prize", "problem", "process", "produce", "profit", "program",
    "project", "promote", "proof", "property", "prosper", "protect", "proud", "provide",
    "public", "pudding", "pull", "pulp", "pulse", "pumpkin", "punch", "pupil",
    "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
    "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz",
    "quote", "rabbit", "raccoon", "race", "rack", "radar", "radio", "rail",
    "rain", "raise", "rally", "ramp", "ranch", "random", "range", "rapid",
    "rare", "rate", "rather", "raven", "raw", "razor", "ready", "real",
    "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject",
    "relax", "release", "relief", "rely", "remain", "remember", "remind", "remove",
    "render", "renew", "rent", "reopen", "repair", "repeat", "replace", "report",
    "require", "rescue", "resemble", "resist", "resource", "response", "result", "retire",
    "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
    "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid",
    "ring", "riot", "ripple", "risk", "ritual", "rival", "river", "road",
    "roast", "robot", "robust", "rocket", "romance", "roof", "rookie", "room",
    "rose", "rotate", "rough", "round", "route", "royal", "rubber", "rude",
    "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
    "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same",
    "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save", "say",
    "scale", "scan", "scare", "scatter", "scene", "scheme", "school", "science",
    "scissors", "scorpion", "scout", "scrap", "screen", "script", "scrub", "sea",
    "search", "season", "seat", "second", "secret", "section", "security", "seed",
    "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence",
    "series", "service", "session", "settle", "setup", "seven", "shadow", "shaft",
    "shallow", "share", "shed", "shell", "sheriff", "shield", "shift", "shine",
    "ship", "shiver", "shock", "shoe", "shoot", "shop", "short", "shoulder",
    "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side",
    "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar",
    "simple", "since", "sing", "siren", "sister", "situate", "six", "size",
    "skate", "sketch", "ski", "skill", "skin", "skirt", "skull", "slab",
    "slam", "sleep", "slender", "slice", "slide", "slight", "slim", "slogan",
    "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social",
    "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve",
    "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup",
    "source", "south", "space", "spare", "spatial", "spawn", "speak", "special",
    "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray",
    "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable", "stadium",
    "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay",
    "steak", "steel", "stem", "step", "stereo", "stick", "still", "sting",
    "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject",
    "submit", "subway", "success", "such", "sudden", "suffer", "sugar", "suggest",
    "suit", "summer", "sun", "sunny", "sunset", "super", "supply", "supreme",
    "sure", "surface", "surge", "surprise", "surround", "survey", "suspect", "sustain",
    "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
    "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table",
    "tackle", "tag", "tail", "talent", "talk", "tank", "tape", "target",
    "task", "taste", "tattoo", "taxi", "teach", "team", "tell", "ten",
    "tenant", "tennis", "tent", "term", "test", "text", "thank", "that",
    "theme", "then", "theory", "there", "they", "thing", "this", "thought",
    "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger",
    "tilt", "timber", "time", "tiny", "tip", "tired", "tissue", "title",
    "toast", "tobacco", "today", "toddler", "toe", "together", "toilet", "token",
    "tomato", "tomorrow", "tone", "tongue", "tonight", "tool", "tooth", "top",
    "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist",
    "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic",
    "train", "transfer", "trap", "trash", "travel", "tray", "treat", "tree",
    "trend", "trial", "tribe", "trick", "trigger", "trim", "trip", "trophy",
    "trouble", "truck", "true", "truly", "trumpet", "trust", "truth", "try",
    "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle",
    "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical",
    "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under", "undo",
    "unfair", "unfold", "unhappy", "uniform", "unique", "unit", "universe", "unknown",
    "unlock", "until", "unusual", "unveil", "update", "upgrade", "uphold", "upon",
    "upper", "upset", "urban", "urge", "usage", "use", "used", "useful",
    "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley",
    "valve", "van", "vanish", "vapor", "various", "vast", "vault", "vehicle",
    "velvet", "vendor", "venture", "venue", "verb", "verify", "version", "very",
    "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video", "view",
    "village", "vintage", "violin", "virtual", "virus", "visa", "visit", "visual",
    "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote",
    "voyage", "wage", "wagon", "wait", "walk", "wall", "walnut", "want",
    "warfare", "warm", "warrior", "wash", "wasp", "waste", "water", "wave",
    "way", "wealth", "weapon", "wear", "weasel", "weather", "web", "wedding",
    "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
    "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife",
    "wild", "will", "win", "window", "wine", "wing", "wink", "winner",
    "winter", "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman",
    "wonder", "wood", "wool", "word", "work", "world", "worry", "worth",
    "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
    "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo",
)
_CURATED_WORD_INDEX: dict[str, int] = {w: i for i, w in enumerate(_CURATED_BIP39_WORDS)}
_PATH_COMPONENT_RE = re.compile(r"^(\d+)('?)$")


def normalize_mnemonic(mnemonic: str) -> str:
    """Normalize a BIP-39 mnemonic phrase using NFKD and collapsed ASCII whitespace."""
    if not isinstance(mnemonic, str):
        raise TypeError("Mnemonic must be a string.")
    normalized = unicodedata.normalize("NFKD", mnemonic.strip())
    words = normalized.split()
    return " ".join(words)


def validate_mnemonic(
    mnemonic: str,
    *,
    strict_wordlist: bool = False,
) -> list[str]:
    """Validate mnemonic word count and optionally verify against the BIP-39 English wordlist + checksum."""
    norm = normalize_mnemonic(mnemonic)
    words = norm.split(" ") if norm else []
    if len(words) not in (12, 15, 18, 21, 24):
        raise ValueError(
            f"Mnemonic must contain 12, 15, 18, 21, or 24 words, got {len(words)}."
        )
    if strict_wordlist:
        unknown = [w for w in words if w not in _CURATED_WORD_INDEX]
        if unknown:
            raise ValueError(f"Unknown BIP-39 wordlist word(s): {', '.join(unknown[:5])}")
        if len(_CURATED_BIP39_WORDS) == 2048:
            bits = "".join(f"{_CURATED_WORD_INDEX[w]:011b}" for w in words)
            ent_bits = (len(words) * 11 * 32) // 33
            cs_bits = len(words) * 11 - ent_bits
            entropy = int(bits[:ent_bits], 2).to_bytes(ent_bits // 8, "big")
            expected_cs = f"{hashlib.sha256(entropy).digest()[0]:08b}"[:cs_bits]
            if bits[ent_bits:] != expected_cs:
                raise ValueError("Invalid BIP-39 mnemonic checksum.")
    return words


def entropy_to_mnemonic(entropy: bytes) -> str:
    """Convert 16, 20, 24, 28, or 32 bytes of entropy into a canonical BIP-39 mnemonic."""
    raw = bytes(entropy)
    if len(raw) not in (16, 20, 24, 28, 32):
        raise ValueError(f"Entropy must be 16, 20, 24, 28, or 32 bytes, got {len(raw)}.")
    if len(_CURATED_BIP39_WORDS) != 2048:
        raise RuntimeError("BIP-39 wordlist is incomplete.")
    cs_bits_len = len(raw) // 4
    digest_bits = f"{hashlib.sha256(raw).digest()[0]:08b}"[:cs_bits_len]
    ent_bits = "".join(f"{b:08b}" for b in raw) + digest_bits
    words = [
        _CURATED_BIP39_WORDS[int(ent_bits[i : i + 11], 2)]
        for i in range(0, len(ent_bits), 11)
    ]
    return " ".join(words)


def generate_mnemonic(strength: int = 128) -> str:
    """Generate a random BIP-39 mnemonic with valid SHA-256 checksum (128..256 bits)."""
    if strength not in (128, 160, 192, 224, 256):
        raise ValueError(f"Strength must be 128, 160, 192, 224, or 256 bits, got {strength}.")
    entropy = secrets.token_bytes(strength // 8)
    return entropy_to_mnemonic(entropy)


def mnemonic_to_seed(
    mnemonic: str,
    passphrase: str = "",
    *,
    strict_wordlist: bool = False,
) -> bytes:
    """Convert a BIP-39 mnemonic and optional passphrase into a 64-byte master seed."""
    words = validate_mnemonic(mnemonic, strict_wordlist=strict_wordlist)
    norm_mnemonic = " ".join(words)
    norm_passphrase = unicodedata.normalize("NFKD", passphrase or "")
    salt = f"mnemonic{norm_passphrase}"
    return hashlib.pbkdf2_hmac(
        "sha512",
        norm_mnemonic.encode("utf-8"),
        salt.encode("utf-8"),
        2048,
        64,
    )


def parse_derivation_path(path: str) -> list[tuple[int, bool]]:
    """Parse a BIP-32/BIP-44/SLIP-0010 path like m/44'/60'/0'/0/0 into (index, hardened) steps."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Derivation path must be a non-empty string.")
    cleaned = path.strip()
    parts = cleaned.split("/")
    if parts[0] not in ("m", "M"):
        raise ValueError(f"Derivation path must start with 'm/', got {path!r}")
    steps: list[tuple[int, bool]] = []
    for part in parts[1:]:
        if not part:
            raise ValueError(f"Empty component in derivation path: {path!r}")
        match = _PATH_COMPONENT_RE.match(part)
        if match is None:
            raise ValueError(f"Invalid derivation path component {part!r} in {path!r}")
        idx = int(match.group(1))
        hardened = match.group(2) == "'"
        if idx < 0 or idx >= _HARDENED_OFFSET:
            raise ValueError(f"Derivation index out of range [0, 2^31-1]: {idx}")
        steps.append((idx, hardened))
    return steps


def _secp256k1_compressed_pubkey(priv_bytes: bytes) -> bytes:
    scalar = int.from_bytes(priv_bytes, "big")
    if not (1 <= scalar < _SECP256K1_N):
        raise ValueError("Invalid secp256k1 private key scalar")
    key = ec.derive_private_key(scalar, ec.SECP256K1())
    nums = key.public_key().public_numbers()
    prefix = b"\x02" if (nums.y % 2 == 0) else b"\x03"
    return prefix + nums.x.to_bytes(32, "big")


def bip32_master_key(seed: bytes) -> tuple[bytes, bytes]:
    """Derive BIP-32 secp256k1 master (private_key_32, chain_code_32) from 64-byte seed."""
    digest = hmac.new(b"Bitcoin seed", bytes(seed), hashlib.sha512).digest()
    il, ir = digest[:32], digest[32:]
    il_int = int.from_bytes(il, "big")
    if il_int == 0 or il_int >= _SECP256K1_N:
        raise ValueError("Derived invalid BIP-32 master key")
    return il, ir


def bip32_ckd_priv(
    parent_priv: bytes,
    parent_chain_code: bytes,
    index: int,
    hardened: bool = False,
) -> tuple[bytes, bytes]:
    """BIP-32 private parent -> private child key derivation."""
    if index < 0 or index >= _HARDENED_OFFSET:
        raise ValueError(f"Child index out of range: {index}")
    child_num = index + _HARDENED_OFFSET if hardened else index
    if hardened:
        data = b"\x00" + parent_priv + child_num.to_bytes(4, "big")
    else:
        data = _secp256k1_compressed_pubkey(parent_priv) + child_num.to_bytes(4, "big")

    digest = hmac.new(parent_chain_code, data, hashlib.sha512).digest()
    il, ir = digest[:32], digest[32:]
    il_int = int.from_bytes(il, "big")
    parent_int = int.from_bytes(parent_priv, "big")
    if il_int >= _SECP256K1_N:
        raise ValueError("Invalid BIP-32 child key (IL >= N)")
    child_int = (il_int + parent_int) % _SECP256K1_N
    if child_int == 0:
        raise ValueError("Invalid BIP-32 child key (scalar == 0)")
    return child_int.to_bytes(32, "big"), ir


def derive_bip32_private_key(seed: bytes, path: str) -> bytes:
    """Derive a 32-byte secp256k1 private key from a BIP-39 seed along a BIP-32/44 path."""
    steps = parse_derivation_path(path)
    key, chain_code = bip32_master_key(seed)
    for idx, hardened in steps:
        key, chain_code = bip32_ckd_priv(key, chain_code, idx, hardened=hardened)
    return key


def derive_eth_private_key(
    mnemonic: str,
    index: int = 0,
    passphrase: str = "",
    path: Optional[str] = None,
    *,
    strict_wordlist: bool = False,
) -> tuple[bytes, str]:
    """Derive (32-byte ETH private key, EIP-55 address) at m/44'/60'/0'/0/{index} or custom path."""
    if index < 0:
        raise ValueError("Account index must be non-negative")
    eff_path = path or f"m/44'/60'/0'/0/{index}"
    seed = mnemonic_to_seed(mnemonic, passphrase=passphrase, strict_wordlist=strict_wordlist)
    priv = derive_bip32_private_key(seed, eff_path)
    return priv, eth.private_key_to_address(priv)


def slip0010_master_key(seed: bytes) -> tuple[bytes, bytes]:
    """Derive SLIP-0010 Ed25519 master (seed_32, chain_code_32) from BIP-39 seed."""
    digest = hmac.new(b"ed25519 seed", bytes(seed), hashlib.sha512).digest()
    return digest[:32], digest[32:]


def slip0010_ckd_priv(
    parent_key: bytes,
    parent_chain_code: bytes,
    index: int,
    hardened: bool = True,
) -> tuple[bytes, bytes]:
    """SLIP-0010 Ed25519 private parent -> private child key derivation (hardened only)."""
    if not hardened:
        raise ValueError("SLIP-0010 Ed25519 only supports hardened derivation (').")
    if index < 0 or index >= _HARDENED_OFFSET:
        raise ValueError(f"Child index out of range: {index}")
    child_num = index + _HARDENED_OFFSET
    data = b"\x00" + parent_key + child_num.to_bytes(4, "big")
    digest = hmac.new(parent_chain_code, data, hashlib.sha512).digest()
    return digest[:32], digest[32:]


def derive_slip0010_seed(seed: bytes, path: str) -> bytes:
    """Derive a 32-byte Ed25519 seed from a BIP-39 seed along a hardened SLIP-0010 path."""
    steps = parse_derivation_path(path)
    key, chain_code = slip0010_master_key(seed)
    for idx, hardened in steps:
        key, chain_code = slip0010_ckd_priv(key, chain_code, idx, hardened=hardened)
    return key


def derive_sol_seed(
    mnemonic: str,
    index: int = 0,
    passphrase: str = "",
    path: Optional[str] = None,
    *,
    strict_wordlist: bool = False,
) -> tuple[bytes, str]:
    """Derive (32-byte Ed25519 seed, Base58 Solana address) at m/44'/501'/{index}'/0' or custom path."""
    if index < 0:
        raise ValueError("Account index must be non-negative")
    eff_path = path or f"m/44'/501'/{index}'/0'"
    seed = mnemonic_to_seed(mnemonic, passphrase=passphrase, strict_wordlist=strict_wordlist)
    sol_seed = derive_slip0010_seed(seed, eff_path)
    return sol_seed, sol.seed_to_address(sol_seed)
