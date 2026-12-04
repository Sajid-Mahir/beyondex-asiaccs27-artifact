import csv
import re
import time
from collections import deque, defaultdict
from urllib.parse import urlparse
from google_play_scraper import app, search

# Demographically Grounded Thresholds for Bangladesh (~65M Smartphone Users)
TIER_1_THRESHOLD = 1000000   # >= 1M installs (Enterprise, Banking & National Flagships)
TIER_2_THRESHOLD = 50000     # 50k - 999k installs (Mid-Market Commercial & Agencies)
MIN_INSTALL_FLOOR = 1000     # < 1,000 installs dropped as inactive/toy apps

# Strict Unified Developer Cap (Total apps allowed per publisher across ALL tiers)
MAX_TOTAL_APPS_PER_DEV = 3   # Absolute maximum apps from any single publisher
MAX_TIER_3_PER_DEV = 2       # Maximum Tier 3 apps from any single publisher

# 32 Verified Seed Apps across Five Sensitive Bangladeshi Verticals
# (14 MFS/banking, 5 telecom/VoIP, 5 e-commerce, 4 mobility/logistics, 4 healthcare/citizen services).
# Specific commercial package IDs are redacted during coordinated disclosure; supply Play Store IDs here to re-crawl.
SEED_PACKAGES = [
    # Example schema: "com.<bank-or-mfs>.app", "com.<telco>.app", ...
]

# Sector Search Queries across Five Sensitive Verticals
# Specific commercial institution queries are redacted during coordinated disclosure; supply regional queries here.
SECTOR_QUERIES = [
    "mobile banking bangladesh",
    "digital wallet bangladesh",
    "telecom self care bangladesh",
    "utility bill pay bangladesh",
    "courier delivery bangladesh",
    "telemedicine health bangladesh",
    "online shopping bangladesh",
    "isp bill pay bangladesh",
    "pos software bangladesh",
]

EXCLUDED_GENRES = {
    "BOOKS_AND_REFERENCE", "COMICS", "PERSONALIZATION", "ART_AND_DESIGN",
    "PHOTOGRAPHY", "VIDEO_PLAYERS", "MUSIC_AND_AUDIO", "ENTERTAINMENT",
    "WEATHER", "DATING", "BEAUTY", "EVENTS", "PARENTING", "LIBRARIES_AND_DEMO",
    "EDUCATION"
}

# Bilingual Static Content, Offline Calculators, Directories & Job Circulars to Exclude
STATIC_CONTENT_KEYWORDS = [
    "quran", "al-quran", "namaz", "prayer time", "hadith", "dua", "zikr", "tasbih",
    "islamic book", "tafsir", "bcs", "mcq", "question bank", "job preparation",
    "job solution", "job circular", "alljobcircular", "bdjobcircular", "sobkhobor",
    "daliyjobs", "admission test", "guide book", "class 6", "class 7", "class 8",
    "class 9", "class 10", "hsc", "ssc", "dictionary", "vocabulary", "ielts",
    "wallpaper", "ringtone", "sticker", "photo frame", "status", "sms", "jokes",
    "recipe", "ranna", "horoscope", "astrology", "panjika", "calendar", "clock",
    "talking_clock", "fm radio", "live tv", "newspaper", "patrika", "calculator",
    "land survey", "bdlandsurveyor", "quotes", "bus route", "busroute",
    "dhaka_bus_route", "dhakacitybusroute", "bus metro", "contackbook",
    "phonebook", "directory", "mynabiganj", "narsingdi1",
    # Bengali Unicode static terms
    "কুরআন", "কোরআন", "নামাজ", "নামায", "হাদিস", "হাদীস", "দোয়া", "দোয়া",
    "যিকির", "জিকির", "তাসবিহ", "তাফসীর", "তাওহীদ", "বাণী", "মাসআলা",
    "বিসিএস", "প্রশ্ন ব্যাংক", "চাকরির খবর", "দৈনিক চাকরি", "গাইড", "ডিকশনারি",
    "অভিধান", "ক্যালকুলেটর", "ভূমি জরিপ", "খতিয়ান", "এসো শিখি", "শিখি",
    "শিক্ষা", "রেসিপি", "রান্না", "পত্রিকা", "রাশিফল", "পঞ্জিকা", "স্টিকার",
    "ঘড়ি", "ঘড়ি", "ফোনবুক", "বাস রুট", "ছন্দ", "কবিতা", "গল্প"
]

ALLOWED_GENERIC_TLDS = {
    "com", "net", "org", "io", "xyz", "info", "app", "ai", "tech", "me", "dev", "online", "pe"
}

FOREIGN_PACKAGE_PREFIXES = (
    "ng.", "za.", "in.", "pk.", "lk.", "np.", "ke.", "gh.", "tz.", "ug.", "vn.", "id.", "br.", "ru."
)

FOREIGN_ADDRESS_MARKERS = [
    "india", "kolkata", "calcutta", "west bengal", "assam", "tripura", "mumbai",
    "new delhi", "delhi", "bengaluru", "bangalore", "hyderabad", "chennai", "pune",
    "noida", "gurugram", "gurgaon", "pakistan", "karachi", "lahore", "islamabad",
    "sri lanka", "colombo", "nepal", "kathmandu", "nigeria", "lagos", "abuja",
    "south africa", "johannesburg", "kenya", "nairobi", "ghana", "accra",
    "singapore", "malaysia", "kuala lumpur", "united kingdom", "london",
    "united states", "california", "new york", "canada", "toronto", "australia",
    "germany", "dubai", "united arab emirates", "china", "venezuela", "colombia"
]

FOREIGN_TITLE_MARKERS = [
    "rwanda", "liberia", "tanzania", "uganda", "sierra leone", "ghana", "kenya",
    "nigeria", "south africa", "sri lanka", "pakistan", "nepal", "albania", "polska"
]

BD_GEO_REGIONS = [
    "bangladesh", "dhaka", "chattogram", "chittagong", "sylhet", "khulna",
    "rajshahi", "barishal", "barisal", "rangpur", "mymensingh", "cumilla",
    "comilla", "gazipur", "narayanganj", "banani", "gulshan", "motijheel",
    "uttara", "kawran bazar", "karwan bazar", "tejgaon", "dhanmondi",
    "mohakhali", "mirpur", "badda", "panthapath", "agrabad", "dilkusha"
]

# Regulated domestic developer-name regexes (I_Dev anchor).
# Specific commercial bank, MNO, and enterprise names are redacted during coordinated disclosure.
BD_DEV_PATTERNS = [
    r"\bbangladesh\b", r"\bdhaka\b",
    # Populate with regulated domestic bank, MFS, MNO, and public utility publisher patterns
]

# Generic domestic currency, civic, and geographic ecosystem terms (w_NLP soft signal).
BD_ECOSYSTEM_PATTERNS = [
    r"\bbangladesh\b", r"\bdhaka\b", r"\bbdt\b", r"\btaka\b", r"\bnid\b",
    r"\bbrta\b", r"\bchattogram\b", r"\bsylhet\b", r"\bkhulna\b", r"\brajshahi\b"
]

def assign_tier(min_installs):
    if min_installs >= TIER_1_THRESHOLD:
        return "Tier 1"
    elif min_installs >= TIER_2_THRESHOLD:
        return "Tier 2"
    else:
        return "Tier 3"

def clean_text(val):
    if not val:
        return ""
    return re.sub(r'\s+', ' ', str(val)).strip()

def contains_bangla_script(text):
    return bool(re.search(r'[\u0980-\u09FF]', str(text)))

def extract_hostname(url_str):
    if not url_str:
        return ""
    try:
        parsed = urlparse(url_str if "://" in url_str else "http://" + url_str)
        return (parsed.hostname or "").lower()
    except Exception:
        return ""

def has_bd_domain(email, website, privacy, pkg_lower):
    email_domain = email.split("@")[-1].lower() if "@" in email else ""
    web_host = extract_hostname(website)
    priv_host = extract_hostname(privacy)

    for host in (email_domain, web_host, priv_host):
        if host.endswith(".bd"):
            return True

    if pkg_lower.startswith("bd.com.") or pkg_lower.startswith("bd.gov.") or pkg_lower.startswith("bd.org."):
        return True

    return False

def is_non_crypto_or_static_category(details, pkg_name):
    genre_id = str(details.get("genreId", "")).upper()
    title_lower = str(details.get("title", "")).lower()
    dev_lower = str(details.get("developer", "")).lower()
    pkg_lower = pkg_name.lower()

    if genre_id.startswith("GAME") or genre_id in EXCLUDED_GENRES:
        return True, f"EXCLUDED_CATEGORY ({genre_id})"

    combined = f"{title_lower} {dev_lower} {pkg_lower}"
    for kw in STATIC_CONTENT_KEYWORDS:
        if kw in combined:
            return True, f"STATIC_CONTENT ({kw})"

    return False, ""

def check_foreign_exclusion(details, pkg_name):
    address = str(details.get("developerAddress", "")).lower()
    email = str(details.get("developerEmail", "")).lower()
    website = str(details.get("developerWebsite", "")).lower()
    title = str(details.get("title", "")).lower()
    pkg_lower = pkg_name.lower()

    if pkg_lower.startswith(FOREIGN_PACKAGE_PREFIXES):
        return True, f"FOREIGN_PKG_PREFIX ({pkg_lower[:3]})"

    for marker in FOREIGN_TITLE_MARKERS:
        if re.search(rf"\b{re.escape(marker)}\b", title):
            return True, f"FOREIGN_TITLE ({marker})"

    email_domain = email.split("@")[-1] if "@" in email else ""
    web_host = extract_hostname(website)
    for host in (email_domain, web_host):
        if host and "." in host:
            tld = host.split(".")[-1]
            if tld != "bd" and tld not in ALLOWED_GENERIC_TLDS:
                return True, f"FOREIGN_TLD (.{tld} in {host})"

    if address and "bangladesh" not in address:
        for loc in FOREIGN_ADDRESS_MARKERS:
            if re.search(rf"\b{re.escape(loc)}\b", address):
                return True, f"FOREIGN_ADDRESS ({loc})"

    return False, ""

def calculate_regional_score(details, pkg_name):
    is_foreign, foreign_reason = check_foreign_exclusion(details, pkg_name)
    if is_foreign:
        return 0, foreign_reason, True

    score = 0
    reasons = []

    dev_name = str(details.get("developer", "")).lower()
    email = str(details.get("developerEmail", "")).lower()
    website = str(details.get("developerWebsite", "")).lower()
    privacy = str(details.get("privacyPolicy", "")).lower()
    address = str(details.get("developerAddress", "")).lower()
    title = str(details.get("title", ""))
    description = str(details.get("description", ""))
    pkg_lower = pkg_name.lower()

    if has_bd_domain(email, website, privacy, pkg_lower):
        score += 3
        reasons.append("BD_DOMAIN(+3)")

    if any(re.search(rf"\b{re.escape(region)}\b", address) for region in BD_GEO_REGIONS):
        score += 3
        reasons.append("GEO(+3)")

    if any(re.search(pat, dev_name) for pat in BD_DEV_PATTERNS):
        score += 3
        reasons.append("DEV(+3)")

    if contains_bangla_script(title) or contains_bangla_script(description):
        score += 2
        reasons.append("BANGLA_SCRIPT(+2)")

    combined_text = (title + " " + description).lower()
    matches = sum(1 for pat in BD_ECOSYSTEM_PATTERNS if re.search(pat, combined_text))
    if matches >= 2:
        score += 2
        reasons.append("NLP_2(+2)")
    elif matches == 1:
        score += 1
        reasons.append("NLP_1(+1)")

    reason_str = "+".join(reasons) if reasons else "NO_SIGNALS(0)"
    return score, reason_str, False

def execute_ecosystem_spider(
    target_count=200,
    accepted_csv="regional_ecosystem_tiered.csv",
    audit_log_csv="spider_full_audit_log.csv"
):
    queue = deque(SEED_PACKAGES)
    sector_queries = deque(SECTOR_QUERIES)
    visited_apps = set()
    visited_devs = set()
    verified_devs = set()
    dev_total_counts = defaultdict(int)
    dev_tier3_counts = defaultdict(int)
    app_registry = []

    stats = {
        "total_evaluated": 0,
        "added": 0,
        "dropped_inactive": 0,
        "dropped_category": 0,
        "dropped_foreign": 0,
        "dropped_low_score": 0,
        "skipped_dev_cap": 0
    }

    accepted_fields = ["Title", "Package", "Developer", "Genre", "Installs", "Tier", "Score", "Verification_Reason", "Email"]
    with open(accepted_csv, 'w', newline='', encoding='utf-8') as f:
        csv.DictWriter(f, fieldnames=accepted_fields).writeheader()

    log_fields = ["Status", "Title", "Package", "Developer", "Genre", "Score", "Decision_Reason", "Installs", "Tier", "Email"]
    with open(audit_log_csv, 'w', newline='', encoding='utf-8') as f:
        csv.DictWriter(f, fieldnames=log_fields).writeheader()

    print(f"[*] Starting Final Clean Run (Target={target_count} | Unified Dev Cap={MAX_TOTAL_APPS_PER_DEV})...")

    while (queue or sector_queries) and len(app_registry) < target_count:
        while len(queue) < 5 and sector_queries:
            next_query = sector_queries.popleft()
            print(f"\n[~] Replenishing queue with Bangladeshi sector search: '{next_query}'...")
            try:
                results = search(next_query, lang='en', country='bd')
                for item in results[:15]:
                    pkg = item.get('appId')
                    if pkg and pkg not in visited_apps:
                        queue.append(pkg)
                time.sleep(0.4)
            except Exception:
                pass

        if not queue:
            break

        current_pkg = queue.popleft()
        if not current_pkg or current_pkg in visited_apps:
            continue

        visited_apps.add(current_pkg)

        try:
            details = app(current_pkg, lang='en', country='bd')
            time.sleep(0.4)
        except Exception:
            continue

        stats["total_evaluated"] += 1

        title = clean_text(details.get('title', ''))
        dev_name = clean_text(details.get('developer', ''))
        dev_id = clean_text(details.get('developerId', dev_name))
        genre = clean_text(details.get('genreId', ''))
        email = clean_text(details.get('developerEmail', ''))
        min_installs = details.get('minInstalls', 0) or 0
        tier = assign_tier(min_installs)

        is_seed = current_pkg in SEED_PACKAGES
        is_static, static_reason = is_non_crypto_or_static_category(details, current_pkg)
        score, reason_tag, is_foreign = calculate_regional_score(details, current_pkg)

        if not is_seed and min_installs < MIN_INSTALL_FLOOR:
            stats["dropped_inactive"] += 1
            status = "DROPPED_LOW_INSTALLS"
            decision_reason = f"Installs ({min_installs}) < {MIN_INSTALL_FLOOR}"

        elif not is_seed and is_static:
            stats["dropped_category"] += 1
            status = "DROPPED_STATIC_CATEGORY"
            decision_reason = static_reason

        elif not is_seed and is_foreign:
            stats["dropped_foreign"] += 1
            status = "DROPPED_FOREIGN"
            decision_reason = reason_tag

        elif dev_total_counts[dev_name] >= MAX_TOTAL_APPS_PER_DEV or \
             (tier == "Tier 3" and dev_tier3_counts[dev_name] >= MAX_TIER_3_PER_DEV):
            stats["skipped_dev_cap"] += 1
            status = "SKIPPED_DEV_CAP"
            decision_reason = f"Total dev cap ({dev_total_counts[dev_name]}/{MAX_TOTAL_APPS_PER_DEV}) reached for {dev_name}"

        elif is_seed or score >= 3 or (dev_name in verified_devs and score >= 2):
            stats["added"] += 1
            status = "ADDED"
            if is_seed:
                decision_reason = f"SEED ({reason_tag})"
            elif score >= 3:
                decision_reason = f"HEURISTIC_PASS ({reason_tag})"
            else:
                decision_reason = f"INHERITED_DEV ({reason_tag})"

            verified_devs.add(dev_name)
            dev_total_counts[dev_name] += 1
            if tier == "Tier 3":
                dev_tier3_counts[dev_name] += 1

            accepted_row = {
                "Title": title,
                "Package": current_pkg,
                "Developer": dev_name,
                "Genre": genre,
                "Installs": min_installs,
                "Tier": tier,
                "Score": score,
                "Verification_Reason": decision_reason,
                "Email": email
            }
            app_registry.append(accepted_row)

            with open(accepted_csv, 'a', newline='', encoding='utf-8') as f:
                csv.DictWriter(f, fieldnames=accepted_fields).writerow(accepted_row)

            print(f"  [{len(app_registry)}/{target_count}] [ADDED | {tier}] {title} | {dev_name} ({email})")

            if dev_id not in visited_devs and dev_total_counts[dev_name] < MAX_TOTAL_APPS_PER_DEV:
                visited_devs.add(dev_id)
                try:
                    dev_apps = search(f'pub:{dev_name}', lang='en', country='bd')
                    for d_app in dev_apps[:6]:
                        pkg = d_app.get('appId')
                        if pkg and pkg not in visited_apps:
                            queue.append(pkg)
                    time.sleep(0.4)
                except Exception:
                    pass

            try:
                competitors = search(title, lang='en', country='bd')
                for comp in competitors[:12]:
                    pkg = comp.get('appId')
                    if pkg and pkg not in visited_apps:
                        queue.append(pkg)
                time.sleep(0.4)
            except Exception:
                pass

        else:
            stats["dropped_low_score"] += 1
            status = "DROPPED_LOW_SCORE"
            decision_reason = f"Score {score} < 3 ({reason_tag})"

        log_row = {
            "Status": status,
            "Title": title,
            "Package": current_pkg,
            "Developer": dev_name,
            "Genre": genre,
            "Score": score,
            "Decision_Reason": decision_reason,
            "Installs": min_installs,
            "Tier": tier,
            "Email": email
        }
        with open(audit_log_csv, 'a', newline='', encoding='utf-8') as f:
            csv.DictWriter(f, fieldnames=log_fields).writerow(log_row)

    print("\n" + "=" * 75)
    print(f"[+] Ecosystem Spider Complete!")
    print(f"    Total Candidate Apps Evaluated:     {stats['total_evaluated']}")
    print(f"    -> Verified & Added to Dataset:     {stats['added']} (Saved to {accepted_csv})")
    print(f"    -> Dropped (< 1k Installs Floor):   {stats['dropped_inactive']}")
    print(f"    -> Dropped (Static/Non-Crypto Cat): {stats['dropped_category']}")
    print(f"    -> Dropped (Explicitly Foreign):    {stats['dropped_foreign']}")
    print(f"    -> Dropped (Low Score < 3):         {stats['dropped_low_score']}")
    print(f"    -> Skipped (Developer Cap):         {stats['skipped_dev_cap']}")
    print("-" * 75)
    t1 = sum(1 for a in app_registry if a["Tier"] == "Tier 1")
    t2 = sum(1 for a in app_registry if a["Tier"] == "Tier 2")
    t3 = sum(1 for a in app_registry if a["Tier"] == "Tier 3")
    unique_devs = len(set(a["Developer"] for a in app_registry))
    print(f"    Unique Software Publishers:         {unique_devs}")
    print(f"    Tier 1 (>= 1M Installs):            {t1}")
    print(f"    Tier 2 (50k - 999k Installs):       {t2}")
    print(f"    Tier 3 (1k - 49k Installs):         {t3}")
    print("=" * 75)

if __name__ == "__main__":
    execute_ecosystem_spider(target_count=200)
