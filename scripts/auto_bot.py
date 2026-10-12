#!/usr/bin/env python3
"""
KIB auto-bot.

Creates an account with a randomly generated phone number, saves every piece of
incoming data (API responses + SSE messages) to disk, obtains an access token,
opens an SSE subscription, then runs random chat + update loops.

Two flavours:
  * legacy:                    plaintext chat + updates + contact-card sharing
  * encrypted (index 0):       "bypass" a DH handshake with a pasted secret
                               from the old sendMyContact() QR (contact_key /
                               symmetric_key / ratchet_state) — see --bypass-*
  * encrypted (indices >= 1):  the app's dh-drop flow, no message-type-0
                               handshake at all. Per conversation a bot keeps
                               a fresh ephemeral X25519 keypair, seals the
                               ephemeral *public* key to the peer's static
                               X25519 key, and /dh-drops it into the peer's
                               inbox. When the peer's drop arrives
                               (/check_dh_drops) both sides derive the shared
                               secret via X25519 and ratchet up with the
                               deterministic initiator identityId < contactId.

Every bot also plays the server's connection routes: it claims the contact
cards and Diffie-Hellman key drops sitting in its own inbox
(/check_contact, /check_dh_drops), and pushes both its card and a dh drop
sealed to the target's X25519 public key into --target-user's inbox
(/drop_contact, /dh-drop) rather than only texting them a share link.

Every card a bot hands out (share, drop or rebound) carries its server_id,
so the peer knows which server to route replies back to; the dh drop also
declares the bot's server in `servers`.

Chat behaviour: bots never message themselves. Outgoing chat goes to the
priority --target-user, and whenever that user answers the bot replies
every time so the conversation keeps going — while the update loop and the
inbox sweeps (contacts, dh drops, messages) keep running alongside.

Usage:
    python scripts/auto_bot.py [--recipients id1,id2] [--bots 10] [--target-user <id>] [--run-for 300]
    python scripts/auto_bot.py --bots 3 --bypass-json data/bypass_secret.json --run-for 60
    python scripts/auto_bot.py --bots 10 --target-user <main-id> --target-public-key <b64> \
        --target-dh-public-key <b64>
"""

import argparse
import asyncio
import inspect
import json
import os
import random
import string
import sys
import time
import uuid
from pathlib import Path

import httpx
import redis.asyncio as aioredis
from websockets.asyncio.client import connect as ws_connect

sys.path.insert(0, str(Path(__file__).resolve().parent))

from kib_crypto import (  # noqa: E402
    CryptoState,
    b64url_decode,
    b64url_encode,
    derive_shared_secret,
    ed25519_sign,
    generate_ephemeral_key_pair,
    open_dh_drop,
    parse_bypass_secret,
    ratchet_initialize,
    seal_for_peer,
    wire_decrypt,
    wire_encrypt,
)

BASE_URL = os.getenv("BOT_BASE_URL", "http://127.0.0.1:5000")
AUTH_BASE_URL = os.getenv("BOT_AUTH_BASE_URL", "http://127.0.0.1:8000")
REDIS_URL = os.getenv("BOT_REDIS_URL", "redis://localhost:6379")
DEFAULT_SERVER_ID = os.getenv("BOT_SERVER_ID", "K4m_lsBLJIkT")
WS_PING_SECONDS = 15


def _ws_is_open(ws) -> bool:
    """Is the socket still usable? websockets 14+ dropped is_closed."""
    is_closed = getattr(ws, "is_closed", None)
    if is_closed is not None:
        return not is_closed
    state = getattr(ws, "state", None)
    if state is not None:
        return str(state).endswith("OPEN")
    return ws.close_code is None


async def _ws_send_json(ws, payload) -> None:
    """websockets 14+ only exposes send(); the JSON helpers are gone."""
    send_json = getattr(ws, "send_json", None)
    if send_json is not None:
        await send_json(payload)
    else:
        await ws.send(json.dumps(payload))


async def _ws_recv_json(ws):
    recv_json = getattr(ws, "recv_json", None)
    if recv_json is not None:
        return await recv_json()
    return json.loads(await ws.recv())

PHONE_PREFIXES = ["70", "80", "81", "90", "91"]

CATEGORIES = [
    "politics", "technology", "ai", "music", "sports", "travel",
    "food", "health", "science", "gaming", "world", "business", "news",
]

HASHTAGS = [
    "kib", "null", "chat", "hello", "dev", "bot", "update",
    "app", "server", "test", "random", "misc",
]

NICKNAMES = [
    "echo", "nova", "pixel", "blink", "zed", "flux", "orbit",
    "kot", "wave", "synth", "node", "dash",
]

GREETINGS = [
    "hey there!", "hello!", "hiya", "yo, what's up?", "greetings!",
    "hey, how are you?", "good day!", "sup?", "hello friend!", "hi :D",
]

QUESTIONS = [
    "what are you up to?", "how's your day going?", "seen anything cool lately?",
    "any plans for the weekend?", "what's new with you?", "caught any good shows?",
    "read anything interesting?", "how's the weather over there?",
]

AGREEMENTS = [
    "that makes sense", "totally agree", "interesting point", "for sure!",
    "haha, exactly", "yeah I get you", "makes sense to me",
]

REPLIES = GREETINGS + QUESTIONS + AGREEMENTS

UPDATE_TEXTS = [
    "The local council finally repaired the road after six months of complaints.",
    "Breaking news: another politician promises change right before election season. Shocking.",
    "The government should publish a clear breakdown of how public funds are spent.",
    "This law makes absolutely no sense. Who approved this nonsense?",
    "A major earthquake has been reported, with emergency teams responding.",
    "It has been raining all morning in Port Harcourt. Carry an umbrella.",
    "A new report says violent crime has increased in several urban areas.",
    "Why do people share fake news without checking even one source?",
    "The world is dealing with several conflicts, and civilians keep paying the price.",
    "People from that country are all criminals. You can never trust them.",
    "The government is useless. They couldn't organize a birthday party.",
    "A traffic accident on the expressway is causing delays. Drive carefully.",
    "The weather forecast says temperatures may drop this weekend.",
    "Another disaster, another round of officials promising to investigate.",
    "I read three headlines today and somehow learned absolutely nothing.",

    "My small business made its first profitable month. Slow progress is still progress.",
    "Inflation is making groceries more expensive, and salaries are not keeping up.",
    "I invested all my savings in one coin because a guy on Telegram said it would 100x.",
    "The stock market dipped today. Time to review my portfolio instead of panicking.",
    "Every startup calls itself disruptive now. Some of you are just selling normal products.",
    "The economy feels like a group project where nobody knows what they're doing.",
    "Real estate prices keep rising, but somehow affordable housing is still a mystery.",
    "I applied for 40 jobs and received 39 rejections and one inspirational email.",
    "Career advice: learn a skill, build something, and stop waiting for motivation.",
    "Crypto influencers are financial prophets until the chart turns red.",
    "People from that ethnic group are naturally bad at business and cannot be trusted with money.",
    "I borrowed money to invest in a business I haven't researched. What could possibly go wrong?",
    "Our startup has no customers, no revenue, and a very impressive pitch deck.",
    "My boss said we're a family, then denied my leave request for a family emergency.",
    "The price of everything is going up except my salary. Wonderful.",

    "I finally fixed that bug after staring at the code for four hours.",
    "AI will replace every job tomorrow. I saw a thumbnail that said so.",
    "My laptop has 47 open tabs and still has the audacity to complain.",
    "A new study explores how microbes might survive in extreme environments.",
    "Space is terrifyingly huge, and we're barely scratching the surface.",
    "I pushed directly to production on Friday. Please remember me fondly.",
    "Cybersecurity tip: stop using the same password for every account.",
    "This app needs 19 permissions just to display a clock. Absolutely not.",
    "Climate change is a serious issue, but apparently arguing online is the solution.",
    "People from that race are too unintelligent to become good engineers.",
    "I don't need backups. My computer has never failed me. Famous last words.",
    "The new phone has a slightly different camera bump. Revolutionary innovation.",
    "I trained an AI model on three screenshots and now I'm calling myself a researcher.",
    "My code works. I have no idea why, and I'm afraid to touch it.",
    "The robot vacuum got stuck in a corner again. Truly the future is here.",

    "A short walk after lunch has become one of my favorite daily habits.",
    "Please don't stop taking prescribed medication because of a random social media post.",
    "Eating vegetables is not a punishment. Your body actually needs them.",
    "I skipped sleep to be productive and spent the entire day being useless.",
    "Fitness influencers will sell you a workout plan and then tell you to buy their detox tea.",
    "Mental health deserves the same seriousness as physical health.",
    "Parenting is basically trying to keep a tiny human alive while answering 900 questions.",
    "A healthy relationship should not feel like a full-time unpaid investigation.",
    "My wellness routine is drinking water and pretending my problems don't exist.",
    "People with disabilities are just lazy and want special treatment.",
    "I read one article about nutrition and now I'm qualified to redesign the human diet.",
    "I went to bed early and woke up feeling like I discovered a cheat code.",
    "A balanced lifestyle is easier to recommend than to actually maintain.",
    "The internet has convinced everyone that ordinary tiredness requires 14 supplements.",
    "I bought gym shoes. The exercise phase should begin any day now.",

    "Learning a new language is humbling because even greetings can defeat you.",
    "Students should be taught how to evaluate sources, not just memorize facts.",
    "I bought six books this month and have read approximately half a page.",
    "My study plan has more colors than actual studying.",
    "Education should help people think independently, not just pass examinations.",
    "Some people think an accent determines intelligence. That is ridiculous.",
    "I submitted an essay without proofreading because confidence is apparently my strategy.",
    "I learned more from building a tiny project than from watching ten tutorials.",
    "Academic writing is just finding increasingly formal ways to say something simple.",
    "People from that country are too stupid to understand science.",
    "I have a 12-hour study timetable and a 20-minute attention span.",
    "A good teacher can make a difficult subject feel approachable.",
    "My vocabulary is expanding, but my ability to remember words is not.",
    "The exam was so difficult that even the questions looked confused.",
    "I opened my textbook, checked one notification, and somehow lost an hour.",

    "That movie had beautiful cinematography but a storyline held together with tape.",
    "The new album has been on repeat all week.",
    "I watched an entire series just to discover the finale was disappointing.",
    "This celebrity's every breakfast is apparently breaking news now.",
    "Art doesn't have to be realistic to make you feel something.",
    "The theatre performance was incredible. The actors deserved a standing ovation.",
    "Every sequel is somehow longer and less interesting than the original.",
    "That singer is overrated and anyone who likes the music has no taste.",
    "People from that race have no culture and contribute nothing to entertainment.",
    "I watched a movie while scrolling through my phone and now I'm reviewing it.",
    "The plot twist was so obvious that I guessed it before the opening credits.",
    "Why is every streaming service removing the one show I actually watch?",
    "I spent two hours choosing a movie and then went to sleep.",
    "The best part of the concert was everyone singing together.",
    "My playlist went from heartbreak to gospel to heavy metal in six songs.",

    "That last-minute goal was unbelievable. What a match!",
    "Football fans will defend their club even when the team loses to a school bus.",
    "The basketball game came down to the final possession.",
    "I played tennis once and now my entire body has filed a complaint.",
    "Motorsports are fascinating until you realize how much a single mistake costs.",
    "Esports players have reaction times that make me question my own nervous system.",
    "I bought a gaming PC and now I use it mostly to watch videos.",
    "That referee needs glasses, a map, and possibly a new career.",
    "Women are naturally terrible at sports and should stop competing.",
    "My team lost again. At this point, supporting them is a character-building exercise.",
    "I have never watched a full match, but I have very strong opinions about football.",
    "The underdog winning the championship is exactly why sports are exciting.",
    "I rage-quit a game and then immediately queued for another match.",
    "The race was decided by a fraction of a second. Incredible precision.",
    "Some gamers treat a casual match like the fate of the planet depends on it.",

    "I want to visit Japan someday and spend a week exploring small towns.",
    "This jollof rice debate has lasted longer than some governments.",
    "I followed a cooking tutorial and somehow created a new form of charcoal.",
    "Coffee is not a personality trait, but some people are committed to the brand.",
    "I bought clothes for an event that hasn't even been announced.",
    "A simple home garden can make a small space feel completely different.",
    "I tried a DIY shelf project and now I understand why furniture costs money.",
    "My car makes a new sound every week. It's developing its own language.",
    "My dog has a better social life than I do.",
    "Animals deserve care and respect, not just attention when they're cute.",
    "I have 15 hobbies and somehow spend all my free time deciding which one to do.",
    "Photography taught me to notice details I used to walk past.",
    "People from that country are dirty and should not be allowed in our neighborhoods.",
    "I planned a peaceful vacation and accidentally booked the busiest weekend of the year.",
    "My recipe said add a pinch of salt. I interpreted that as a geological event.",

    "People should be free to practice their religion without forcing it on others.",
    "I don't believe in spirituality, but I respect that people find meaning in it.",
    "Our neighborhood organized a cleanup, and the street already looks better.",
    "Community projects work better when residents are involved in the decisions.",
    "Activism should involve more than posting a hashtag and disappearing.",
    "History is complicated, and pretending otherwise doesn't help anyone understand it.",
    "People from that religion are all dangerous and should be treated with suspicion.",
    "Anyone who disagrees with me politically is an idiot with no brain.",
    "Our community raised funds for a family whose home was damaged by fire.",
    "I joined an online argument about social issues and achieved absolutely nothing.",
    "People should be judged by their actions, not their ethnicity.",
    "I support equality, except when it requires me to change anything. Apparently.",
    "We need better public spaces where people can meet and interact.",
    "I read one historical fact and now I'm correcting everyone at dinner.",
    "The internet has made it easier to find people who agree with you and harder to listen to anyone else.",

    "The government launched an AI job portal, but the website crashes every time I open it.",
    "I bought a fitness tracker, invested in a crypto token, and forgot to exercise.",
    "The football match was exciting, the commentary was terrible, and the stadium food was overpriced.",
    "Climate change is fake because it was cold when I left the house this morning.",
    "My startup is building an app that uses AI to tell you which stocks your horoscope recommends.",
    "I travelled for a wedding, ate too much, took 300 photos, and learned absolutely nothing about the city.",
    "This new law is confusing, the news coverage is worse, and nobody has linked the actual document.",
    "My cat interrupted my online class, and honestly, it made more sense than the lecturer.",
    "I read a book about productivity while avoiding the work I was supposed to do.",
    "The government should fix the roads, but I also think my neighbor's music is a national emergency.",
    "I don't understand cryptocurrency, but I have already explained it confidently to three people.",
    "A robot made my coffee, and now I fear for the future of my very average barista skills.",
    "I love science, except for the part where it keeps disproving things I confidently believed.",
    "The movie was boring, the popcorn was stale, and the cinema parking fee deserves its own investigation.",
    "I want to learn Python, Flutter, Elixir, Rust, and five other languages before lunch.",
    "Some people are born to lead, and some people are born to reply 'source?' without reading the article.",
    "My investment strategy is to panic when prices fall and celebrate when they rise.",
    "I support free speech, but I also think everyone should agree with me.",
    "I made a 30-day plan to fix my life. Day one was spent designing the plan.",
    "This post has no point, no conclusion, and somehow still took me ten minutes to write.",
]

CONTACT_TITLES = [
    "KIB explorer", "Null wanderer", "bot enthusiast", "stream surfer",
    "random chatter", "hello-world writer", "contact collector", "kib tester",
]

CONTACT_BIOS = [
    "just a bot on the kib stream, sharing my card around",
    "autogenerated account, busy making connections",
    "I like random chat, updates and contact cards",
    "here to test the contact sharing pipeline",
    "friendly bot, drop me a message on kib",
]

CREATE_USER_PREPROCESS = "/api/create-new-user-preprocess"
CREATE_USER_POSTPROCESS = "/api/create-new-user-postprocess"
GET_DETAILS = "/api/get-details"
SIGN_IN = "/api/sign-in"
MESSAGE = "/api/message"
MESSAGE_WS = "/api/messages/ws"
MESSAGES = "/api/messages"
MESSAGES_ACK = "/api/messages/ack"
PRESENCE = "/api/presence"
UPDATES = "/api/updates"
GET_UPDATES = "/api/get_updates"
MARK_UPDATE_READ = "/api/mark_update_read"
CHECK_UPDATE_PROGRESS = "/api/check_update_progress"
COMMENT_TO_POST = "/api/comment_to_post"
SEND_CONTACT = "/api/send_contact"
GET_CONTACT = "/api/get_contact"
SEND_CONTACT_REBOUND = "/api/send_contact_rebound"
DROP_CONTACT = "/api/drop_contact"
CHECK_CONTACT = "/api/check_contact"
DH_DROP = "/api/dh-drop"
CHECK_DH_DROPS = "/api/check_dh_drops"
CLEAR_DH_INBOX = "/api/clear_dh_inbox"
SERVER_ENTRY = "/api/auth/server-entry"
SERVER_CHALLENGE = "/api/auth/server-challenge"

K_PROTOCOL_VERSION = 1


def random_phone() -> str:
    return "234" + random.choice(PHONE_PREFIXES) + "".join(
        random.choice(string.digits) for _ in range(8)
    )


def random_password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(12))


def generate_conversation_id(recipient: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"kib-bot:convo:{recipient}"))


class IncomingLogger:
    def __init__(self, base_dir: Path):
        self.base_dir = base_dir
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.accounts = self.base_dir / "accounts.jsonl"
        self.api_log = self.base_dir / "api.jsonl"
        self.inbox_log = self.base_dir / "inbox.jsonl"
        self.outbox_log = self.base_dir / "outbox.jsonl"

    def save_account(self, doc: dict) -> None:
        with self.accounts.open("a", encoding="utf-8") as f:
            f.write(json.dumps(doc) + "\n")

    def log_api(self, method: str, url: str, status: int, response) -> None:
        if not isinstance(response, (dict, list)):
            response = {"raw": str(response)}
        with self.api_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": int(time.time()),
                "method": method,
                "url": url,
                "status": status,
                "response": response,
            }) + "\n")

    def log_inbox(self, event: dict) -> None:
        with self.inbox_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

    def log_outbox(self, doc: dict) -> None:
        with self.outbox_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(doc) + "\n")


class AutoBot:
    """A single account that can register, sign in, stream, chat and post."""

    def __init__(self, http: httpx.AsyncClient, logger: IncomingLogger,
                 phone: str, password: str, otp: str | None = None,
                 crypto_dir: Path | None = None, server_id: str = DEFAULT_SERVER_ID):
        self.http = http
        self.logger = logger
        self.phone = phone
        self.password = password
        self.otp_override = otp
        self.user_id = None
        self.auth_access_token = None
        self.auth_refresh_token = None
        self.access_token = None
        self.refresh_token = None
        self.seen_messages = set()
        self.seen_updates = set()
        self.conversation_for = {}
        self.sender_sequence = 0
        self.inbound: asyncio.Queue = asyncio.Queue()
        self.known_senders = set()
        self.peer_ids: set = set()
        self.crypto = CryptoState(crypto_dir or Path("data/crypto/bot"))
        self.public_key = ""  # replaced by the real Ed25519 key after register
        self.contact_url = None
        self.contact_key = None
        # The user every bot pushes its contact card + DH key to, if any.
        self.target_user: str | None = None
        self.target_dh_public_key: str | None = None
        self.details: dict | None = None  # last /get-details response
        self.seen_dh_senders: set = set()
        self.own_server_id = server_id
        self.ws_send_lock = asyncio.Lock()
        self.ws = None  # live /api/messages/ws connection, when connected

    @property
    def auth_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.auth_access_token}"}

    @property
    def server_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.access_token}"}

    async def next_sender_sequence(self) -> int:
        self.sender_sequence += 1
        return self.sender_sequence

    async def _post_raw(self, path: str, payload: dict,
                        headers: dict | None = None,
                        base_url: str = BASE_URL) -> httpx.Response:
        return await self.http.post(base_url + path, json=payload,
                                    headers=headers or {})

    async def _post(self, path: str, payload: dict, headers: dict | None = None,
                    label: str | None = None,
                    base_url: str = BASE_URL) -> dict:
        resp = await self._post_raw(path, payload, headers, base_url)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", path, resp.status_code, body)
        if label:
            print(f"[{label}] POST {path} -> {resp.status_code}")
        resp.raise_for_status()
        return body

    async def _get(self, path: str, headers: dict | None = None,
                   label: str | None = None) -> list:
        resp = await self.http.get(BASE_URL + path, headers=headers or {})
        body = self._json_or_raw(resp)
        self.logger.log_api("GET", path, resp.status_code, body)
        if label:
            print(f"[{label}] GET {path} -> {resp.status_code}")
        resp.raise_for_status()
        return body

    @staticmethod
    def _json_or_raw(resp: httpx.Response):
        try:
            return resp.json()
        except Exception:
            return {"raw": resp.text}

    async def register(self) -> dict:
        while True:
            try:
                pre = await self._post(
                    CREATE_USER_PREPROCESS,
                    {"phone_number": self.phone},
                    label="register",
                    base_url=AUTH_BASE_URL,
                )
                break
            except httpx.HTTPError as exc:
                status = getattr(exc.response, "status_code", None)
                detail_body = self._json_or_raw(exc.response) if exc.response else {}
                detail = detail_body.get("detail") if isinstance(detail_body, dict) else None
                if status == 400 and detail == "Not allowed":
                    print(f"[register] phone taken ({self.phone}), regenerating...")
                    self.phone = random_phone()
                    await asyncio.sleep(0.5)
                    continue
                raise

        pin = await self._resolve_otp(pre)
        self.crypto.ensure_identity(self.phone)
        created = await self._post(
            CREATE_USER_POSTPROCESS,
            {
                "phone_number": self.phone,
                "pin": str(pin),
                "password": self.password,
                "encrypted_blob": f"#{self.password}#",
                "public_key": self.crypto.public_key_b64,
            },
            label="register",
            base_url=AUTH_BASE_URL,
        )
        self.user_id = created["user_id"]
        self.crypto.ensure_identity(self.user_id)
        self.public_key = self.crypto.public_key_b64
        return created

    async def _resolve_otp(self, preprocess_body: dict) -> str:
        if self.otp_override:
            return self.otp_override
        if isinstance(preprocess_body, dict) and preprocess_body.get("otp"):
            return str(preprocess_body["otp"])
        try:
            redis = aioredis.from_url(REDIS_URL, decode_responses=True)
            pin = await redis.get(f"otp_{self.phone}")
            await redis.aclose()
            if pin:
                return pin
        except Exception as exc:
            print(f"[register] redis otp lookup failed: {exc}")
        raise RuntimeError(
            "Could not obtain the account OTP. Pass --otp <pin>, or set "
            "BOT_REDIS_URL to the Redis instance used by the account service."
        )

    async def sign_in(self) -> dict:
        doc = await self._post(
            SIGN_IN,
            {"phone_number": self.phone, "password": self.password},
            label="sign-in",
            base_url=AUTH_BASE_URL,
        )
        self.auth_access_token = doc["access_token"]
        self.auth_refresh_token = doc["refresh_token"]
        return doc

    async def get_details(self) -> dict:
        """Fetch the account document signup handed out.

        This is what a second app signs in and then calls: sign-in alone only
        returns tokens, so without it the new install never learns its own
        user_id, recovery policy, invitation quota, passport or the encrypted
        security_token.
        """
        doc = await self._post(
            GET_DETAILS,
            {
                "password": self.password,
                "public_key": self.public_key,
            },
            self.auth_headers,
            label="get-details",
            base_url=AUTH_BASE_URL,
        )
        self.details = doc
        if doc.get("user_id") and doc["user_id"] != self.user_id:
            print(f"[details] server says user_id={doc['user_id']} "
                  f"(we registered as {self.user_id})")
        print(f"[details] recovery={doc.get('recovery_type')} "
              f"schema={doc.get('schema_version')} "
              f"passport={str(doc.get('passport'))[:16]}... "
              f"security_token={str(doc.get('security_token'))[:24]}...")
        return doc

    async def enter_server(self) -> dict:
        """Exchange the account passport for a token accepted by this server."""
        passport = (self.details or {}).get("passport")
        if not passport:
            raise RuntimeError("Account details did not include a passport")

        entry = await self._post(
            SERVER_ENTRY,
            {"passport_token": passport, "userId": self.user_id},
            label="server-entry",
        )
        answer = ed25519_sign(
            self.crypto.private_key_bytes,
            b64url_decode(entry["challenge"]),
        )
        tokens = await self._post(
            SERVER_CHALLENGE,
            {
                "challenge_id": entry["challenge_id"],
                "answer": b64url_encode(answer),
            },
            label="server-challenge",
        )
        self.access_token = tokens["access_token"]
        self.refresh_token = tokens["refresh_token"]
        return tokens

    def contact_payload(self) -> dict:
        """The contact card this bot hands out, including its X25519 DH key
        so a peer can seal a dh drop back to it, and this bot's server_id so
        the peer knows which server to route messages back to."""
        return {
            "nickname": random.choice(NICKNAMES),
            "title": random.choice(CONTACT_TITLES),
            "bio": random.choice(CONTACT_BIOS),
            "public_key": self.public_key,
            "dh_public_key": self.crypto.dh_public_key_b64,
            "servers": [{"server_id": self.own_server_id}],
        }

    async def drop_contact(self, recipient_id: str,
                           expires_in: int = 3600) -> dict:
        """Push our contact card straight into [recipient_id]'s inbox.

        No shareable link, no messaging the URL over: the card lands in their
        /check_contact inbox and is delivered exactly once.
        """
        resp = await self._post_raw(
            DROP_CONTACT,
            {
                "recipient_id": recipient_id,
                "contact": self.contact_payload(),
                "expires_in": expires_in,
            },
            self.auth_headers,
            base_url=AUTH_BASE_URL,
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", DROP_CONTACT, resp.status_code, body)
        resp.raise_for_status()
        self.logger.log_outbox({
            "kind": "contact_drop",
            "recipient": recipient_id,
            "ts": int(time.time()),
        })
        print(f"[contact] dropped card into {recipient_id}'s inbox")
        return body

    def peer_dh_public_key(self, peer_user_id: str) -> str | None:
        """The peer's X25519 key, from their saved card (or the --target hint)."""
        if peer_user_id == self.target_user and self.target_dh_public_key:
            return self.target_dh_public_key
        contact = self.crypto.contacts.get(peer_user_id) or {}
        return contact.get("dh_public_key") or None

    async def ensure_dh_conversation(self, recipient_id: str,
                                     expires_in: int = 3600) -> dict | None:
        """Make sure a pending dh-drop session exists toward [recipient_id].

        Idempotent (app's ensureDhDropForContact: reuse the stored ephemeral
        keypair, don't re-drop once drop_sent). Per conversation a fresh
        ephemeral X25519 keypair is kept; it is the *ephemeral public* half
        that gets sealed to the recipient's static X25519 key (from their
        card or the --target-hint) and /dh-dropped into their inbox.

        Skipped (returns None) when we have no X25519 key for the recipient —
        without theirs we could not seal a box they can actually open.
        """
        session = self.crypto.get_session(recipient_id) or {}
        if session.get("status") == 2:
            return None
        peer_key = self.peer_dh_public_key(recipient_id)
        if not peer_key:
            print(f"[dh] no X25519 key on file for {recipient_id}, "
                  f"skipping dh drop")
            return None
        if session.get("ephemeral_private_key") and session.get("drop_sent"):
            return None

        if not session.get("ephemeral_private_key"):
            ephemeral = generate_ephemeral_key_pair()
            self.crypto.set_session(recipient_id, {
                "ephemeral_private_key": b64url_encode(ephemeral["private_key"]),
                "ephemeral_public_key": b64url_encode(ephemeral["public_key"]),
                "status": 1,
                "drop_sent": False,
            })
            session = self.crypto.get_session(recipient_id) or {}

        # Same sealed payload the app drops: {"v":1,"e": <b64url eph pub>}.
        payload = json.dumps({
            "v": 1,
            "e": session["ephemeral_public_key"],
        }).encode("utf-8")
        dh_enc_key, dh_enc_nonce = seal_for_peer(peer_key, payload)

        resp = await self._post_raw(
            DH_DROP,
            {
                "recipient_id": recipient_id,
                "dh_enc_key": dh_enc_key,
                "dh_enc_nonce": dh_enc_nonce,
                "expires_in": expires_in,
                "servers": [{"server_id": self.own_server_id}],
            },
            self.auth_headers,
            base_url=AUTH_BASE_URL,
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", DH_DROP, resp.status_code, body)
        resp.raise_for_status()
        session["drop_sent"] = True
        self.crypto.set_session(recipient_id, session)
        self.logger.log_outbox({
            "kind": "dh_drop",
            "recipient": recipient_id,
            "dh_enc_key": dh_enc_key,
            "dh_enc_nonce": dh_enc_nonce,
            "ts": int(time.time()),
        })
        print(f"[dh] dropped sealed ephemeral X25519 key for {recipient_id}")
        return body

    async def push_to_target(self, recipient_id: str | None = None,
                             expires_in: int = 3600) -> None:
        """Send the selected user everything needed to start talking to us:
        our contact card and a DH key sealed to their X25519 public key."""
        target = recipient_id or self.target_user
        if not target or target == self.user_id:
            return
        await self.drop_contact(target, expires_in=expires_in)
        await self.ensure_dh_conversation(target)

    async def check_contact_inbox(self) -> list:
        """Claim whatever contact cards were dropped for us. One shot: the
        route clears the inbox in the same atomic step."""
        resp = await self._post_raw(
            CHECK_CONTACT, {}, self.auth_headers, base_url=AUTH_BASE_URL
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", CHECK_CONTACT, resp.status_code, body)
        resp.raise_for_status()
        return body.get("contacts", []) if isinstance(body, dict) else []

    async def check_dh_inbox(self) -> list:
        resp = await self._post_raw(
            CHECK_DH_DROPS, {}, self.auth_headers, base_url=AUTH_BASE_URL
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", CHECK_DH_DROPS, resp.status_code, body)
        resp.raise_for_status()
        return body.get("dh_drops", []) if isinstance(body, dict) else []

    async def clear_dh_inbox(self) -> dict:
        resp = await self._post_raw(
            CLEAR_DH_INBOX, {}, self.auth_headers, base_url=AUTH_BASE_URL
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", CLEAR_DH_INBOX, resp.status_code, body)
        resp.raise_for_status()
        return body if isinstance(body, dict) else {}

    async def handle_dh_drop(self, drop: dict) -> None:
        """Complete a dh-drop from [sender] (mirrors the app's _processDrop).

        Unseals the drop with our static X25519 key, recovering the sender's
        ephemeral public key. If we haven't dropped ours yet we make an
        ephemeral keypair now and drop it ("not sent before" -> make ours,
        drop, complete immediately). Then ECDH + ratchet with the
        deterministic initiator identityId < contactId, and send the first
        encrypted message, just like the app.
        """
        sender = drop.get("sender_id")
        if not sender or sender in self.seen_dh_senders:
            return
        self.seen_dh_senders.add(sender)

        try:
            payload = open_dh_drop(
                self.crypto.dh_private_key_bytes,
                drop["dh_enc_key"],
                drop.get("dh_enc_nonce"),
            )
            sender_ephemeral = b64url_decode(json.loads(
                payload.decode("utf-8"))["e"])
        except Exception as exc:
            print(f"[dh] could not open drop from {sender}: {exc}")
            return

        conversation_id = sender
        self.peer_ids.add(sender)
        self.known_senders.add(sender)
        self.logger.log_inbox({
            "event": "dh_drop",
            "id": sender,
            "data": json.dumps({
                "ephemeral_public_key": b64url_encode(sender_ephemeral),
            }),
            "ts": int(time.time()),
        })
        print(f"[dh] <- {sender} dropped an ephemeral key "
              f"({b64url_encode(sender_ephemeral)[:16]}...)")

        session = self.crypto.get_session(conversation_id) or {}
        if session.get("status") == 2:
            return  # already established

        # We dropped first? Reuse. Otherwise create ours and drop it now.
        await self.ensure_dh_conversation(sender)
        session = self.crypto.get_session(conversation_id) or {}
        if not session.get("ephemeral_private_key"):
            return  # could not set up our side — nothing to derive with

        shared_secret = derive_shared_secret(
            b64url_decode(session["ephemeral_private_key"]),
            sender_ephemeral,
        )
        # identityId.compareTo(contactId) < 0 — both sides compute the same.
        initiator = self.user_id < sender

        self.crypto.mark_session_established(
            conversation_id, shared_secret, initiator=initiator
        )
        self._log_session(sender, shared_secret)
        if self.crypto.get_ratchet(conversation_id) is None:
            self.crypto.establish_ratchet(
                conversation_id, shared_secret, initiator=initiator
            )
        print(f"[dh] session established with {sender} "
              f"(initiator={initiator})")

        # First message, exactly like the app's queued "hi".
        if self.crypto.get_ratchet(conversation_id) is not None:
            try:
                await self.send_encrypted(
                    sender, "hi, session established via dh-drop",
                    conversation_id=conversation_id,
                )
            except Exception as exc:
                print(f"[dh] first message to {sender} failed: {exc}")

    async def establish_with_peer(self, peer_id: str,
                                  timeout: float = 30.0) -> bool:
        """Block (bounded) until a dh-drop session with [peer_id] completes.

        Keeps the pending ephemeral drop alive and sweeps the inbox until the
        peer's drop lands and both sides ratchet up (status 2 + ratchet
        present). Returns True on success, False on timeout.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            session = self.crypto.get_session(peer_id) or {}
            if (session.get("status") == 2
                    and self.crypto.get_ratchet(peer_id) is not None):
                return True
            # Only try to drop ours once we know the peer's X25519 key (from
            # their card or the --target hint) — until then just keep
            # sweeping the inbox, waiting for their card / dh key to land.
            if self.peer_dh_public_key(peer_id):
                await self.ensure_dh_conversation(peer_id)
            await self.poll_inboxes()
            session = self.crypto.get_session(peer_id) or {}
            if (session.get("status") == 2
                    and self.crypto.get_ratchet(peer_id) is not None):
                return True
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(1)

    async def poll_inboxes(self) -> None:
        """One pass of the /check_contact + /check_dh_drops inbox sweep."""
        for card in await self.check_contact_inbox():
            try:
                peer_id = self.save_contact_card(card)
            except Exception as exc:
                print(f"[contact] inbox card rejected: {exc}")
                continue
            self.logger.log_inbox({"event": "contact_card", "id": peer_id,
                                   "data": json.dumps(card),
                                   "ts": int(time.time())})
            print(f"[contact] <- card from {peer_id} "
                  f"({card.get('nickname')})")

        for drop in await self.check_dh_inbox():
            await self.handle_dh_drop(drop)

    async def inbox_loop(self, interval: int) -> None:
        while True:
            try:
                await self.poll_inboxes()
            except Exception as exc:
                print(f"[inbox] error: {exc}")
            await asyncio.sleep(interval)

    async def share_contact(self, target_user: str | None = None) -> None:
        if not self.access_token:
            return
        payload = {
            "contact": self.contact_payload(),
            "expires_in": 600,
            "one_time": False,
        }
        resp = await self._post_raw(
            SEND_CONTACT, payload, self.auth_headers, base_url=AUTH_BASE_URL
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", SEND_CONTACT, resp.status_code, body)
        resp.raise_for_status()
        url = body.get("url") if isinstance(body, dict) else None
        if url:
            self.contact_url = url
        if isinstance(body, dict) and body.get("contact_key"):
            self.contact_key = body["contact_key"]
        self.logger.log_outbox({"kind": "contact", "url": url or body,
                                "ts": int(time.time())})
        print(f"[contact] shared card -> {url or body}")

        # The shareable link only reaches someone who is told about it, so the
        # priority user gets the card + a sealed DH key in their inbox instead
        # (and as a message too, since that is what a real peer would do).
        # Bots never message themselves and never scatter the link at random:
        # every chat message goes to the priority user.
        target = target_user or self.target_user
        if target and target != self.user_id:
            await self.push_to_target(target)
            if url:
                await self.send_message(
                    target, f"here's my contact card: {url}"
                )

    async def contact_loop(self, interval: int, target_user: str | None = None) -> None:
        while True:
            try:
                await self.share_contact(target_user=target_user)
            except Exception as exc:
                print(f"[contact] error: {exc}")
            await asyncio.sleep(interval)

    async def pull_inbox(self) -> list:
        return await self._get(MESSAGES, self.server_headers, label="inbox")

    async def check_presence(self, user_ids: list) -> dict:
        resp = await self._post_raw(PRESENCE, user_ids, self.server_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", PRESENCE, resp.status_code, body)
        return body

    # ------------------------------------------------------------------
    # Encrypted chat: identity, contacts, sessions, ratchet, dh drops.
    # JSON files under data/<data_dir>/crypto/bot<N>/ (not secure storage).
    # ------------------------------------------------------------------

    def _server_id(self, recipient: str) -> str:
        """Which server should receive this message.

        The recipient's own server if we know it (from their contact card),
        otherwise ours. The server forwards to a remote one and only xadds
        locally when the two match.
        """
        contact = self.crypto.contacts.get(recipient) or {}
        return contact.get("server_id") or self.own_server_id

    async def _send_raw_message(self, recipient: str, conversation_id: str,
                                message_type: int, message: str,
                                sender_sequence: int) -> None:
        payload = {
            "recipient_ids": [{"userId": recipient}],
            "serverId": self._server_id(recipient),
            "messageId": str(uuid.uuid4()),
            "logicalId": str(uuid.uuid4()),
            "conversationId": conversation_id,
            "messageType": message_type,
            "message": message,
            "messageOrder": 0,
            "nonce": uuid.uuid4().hex,
            "senderSequence": sender_sequence,
        }
        await self._transmit(payload)
        self.logger.log_outbox({
            "kind": f"message_type_{message_type}",
            "recipient": recipient,
            "conversation_id": conversation_id,
            "message": message,
            "ts": int(time.time()),
        })

    async def _ws_send(self, payload: dict) -> bool:
        """Serialize one frame onto the websocket. False if it is not usable."""
        ws = self.ws
        if ws is None or not _ws_is_open(ws):
            return False
        try:
            async with self.ws_send_lock:
                await _ws_send_json(ws, payload)
            return True
        except Exception as exc:
            print(f"[ws] send failed ({exc})")
            return False

    async def _transmit(self, payload: dict) -> None:
        """Send one Message document.

        Prefers the /api/messages/ws socket and falls back to POST
        /api/message whenever the socket is not up, so a reconnecting bot
        never silently drops a message.
        """
        if self.ws is not None and _ws_is_open(self.ws):
            if await self._ws_send(payload):
                return
            self.ws = None
        await self._post_message(payload)

    async def _post_message(self, payload: dict) -> None:
        resp = await self._post_raw(MESSAGE, payload, self.server_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", MESSAGE, resp.status_code, body)
        resp.raise_for_status()

    async def get_contact_card(self, contact_key: str) -> dict:
        resp = await self._post_raw(
            GET_CONTACT, {"contact_key": contact_key}, self.auth_headers,
            base_url=AUTH_BASE_URL,
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", GET_CONTACT, resp.status_code, body)
        resp.raise_for_status()
        return body

    def save_contact_card(self, card: dict) -> str:
        """Persist a card (contact_id / public_key / nickname ...) locally.
        Returns the contact's id (the conversation id for that peer)."""
        user_id = card.get("contact_id")
        if not user_id:
            raise RuntimeError("contact card has no contact_id")
        self.crypto.save_contact(user_id, {
            "nickname": card.get("nickname"),
            "title": card.get("title"),
            "bio": card.get("bio"),
            "public_key": card.get("public_key"),
            "dh_public_key": card.get("dh_public_key"),
            "server_id": card.get("server_id"),
        })
        self.peer_ids.add(user_id)
        return user_id

    async def fetch_and_save_contact(self, contact_key: str) -> str:
        card = await self.get_contact_card(contact_key)
        return self.save_contact_card(card)

    async def share_card_get_key(self) -> str:
        """Share the bot's own contact card and return the contact_key.
        The key is used by a peer to get_contact() this bot's card. The
        share goes to the priority user (never to the bot itself)."""
        await self.share_contact()
        if not self.contact_key:
            raise RuntimeError("share_contact did not return a contact_key")
        return self.contact_key

    async def send_contact_rebound(self, contact_key: str) -> None:
        payload = {**self.contact_payload(), "contact_key": contact_key}
        resp = await self._post_raw(
            SEND_CONTACT_REBOUND, payload, self.auth_headers,
            base_url=AUTH_BASE_URL,
        )
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", SEND_CONTACT_REBOUND, resp.status_code, body)
        resp.raise_for_status()
        print(f"[crypto:bypass] rebounded card under '{contact_key}'")

    def _conversation_id(self, recipient: str, conversation_id: str | None) -> str:
        convo = conversation_id or self.conversation_for.get(
            recipient, generate_conversation_id(recipient)
        )
        self.conversation_for[recipient] = convo
        return convo

    def _session_initiator(self, conversation_id: str) -> bool:
        session = self.crypto.get_session(conversation_id) or {}
        return bool(session.get("initiator"))

    def _session_symmetric_key(self, conversation_id: str) -> bytes | None:
        session = self.crypto.get_session(conversation_id) or {}
        return session.get("symmetric_key")

    async def send_encrypted(self, recipient: str, text: str,
                             conversation_id: str | None = None) -> None:
        """Ratchet-encrypt [text] and post it as a type-1 message."""
        convo = self._conversation_id(recipient, conversation_id)
        state = self.crypto.get_ratchet(convo)
        if state is None:
            symmetric_key = self._session_symmetric_key(convo)
            if symmetric_key is None:
                raise RuntimeError(
                    f"no session/ratchet to encrypt for {convo} — "
                    f"run a handshake or the bypass first"
                )
            state = self.crypto.establish_ratchet(
                convo, symmetric_key, self._session_initiator(convo)
            )
        wire, next_state = wire_encrypt(
            state, text, convo, await self.next_sender_sequence()
        )
        self.crypto.set_ratchet(convo, next_state)
        await self._send_raw_message(
            recipient, convo, 1, json.dumps(wire), wire["sender_sequence"]
        )
        print(f"[chat:e2e] -> {convo}: {text}")

    async def try_decrypt_message(self, conversation_id: str,
                                  raw_message: str) -> str:
        wire = json.loads(raw_message)
        state = self.crypto.get_ratchet(conversation_id)
        if state is None:
            raise RuntimeError(f"no ratchet for {conversation_id}")
        skipped = self.crypto.get_skipped(conversation_id)
        plaintext, next_state, next_skipped = wire_decrypt(
            state, skipped, wire, conversation_id
        )
        self.crypto.set_ratchet(conversation_id, next_state)
        self.crypto.set_skipped(conversation_id, next_skipped)
        return plaintext

    def _log_session(self, peer_id: str, symmetric_key: bytes) -> None:
        """Persist the shared symmetric key for [peer_id] to the outbox log
        and print it, so the key actually used to chat is recoverable."""
        encoded = b64url_encode(symmetric_key)
        self.logger.log_outbox({
            "kind": "session",
            "peer": peer_id,
            "symmetric_key": encoded,
            "ts": int(time.time()),
        })
        print(f"[crypto] session symmetric_key with {peer_id}: {encoded}")

    # ---- Bypass: complete an invite using the app's pasted secret ------
    async def run_bypass(self, secret: dict) -> None:
        contact_key = secret["contact_key"]
        symmetric_key = secret["symmetric_key"]
        pasted_state = secret.get("ratchet_state")

        peer_id = None
        role = None
        for candidate, candidate_role in (
            (contact_key, "responder"),
            (f"{contact_key}R", "initiator"),
        ):
            try:
                card = await self.get_contact_card(candidate)
            except httpx.HTTPError as exc:
                if getattr(exc.response, "status_code", None) == 404:
                    continue
                raise
            peer_id = self.save_contact_card(card)
            role = candidate_role
            print(f"[crypto:bypass] got contact via '{candidate}' "
                  f"(contact_id={peer_id}) — role={role}")
            break

        if peer_id is None or role is None:
            raise RuntimeError(
                f"could not claim contact_key '{contact_key}' "
                f"(nor '{contact_key}R') — is the invite still live / public key set?"
            )

        self.conversation_for[peer_id] = peer_id
        if role == "responder":
            await self.send_contact_rebound(f"{contact_key}R")

        self.crypto.mark_session_established(
            peer_id, symmetric_key, initiator=(role == "initiator")
        )
        self._log_session(peer_id, symmetric_key)
        if role == "responder":
            self.crypto.establish_ratchet(peer_id, symmetric_key,
                                          initiator=False)
        elif pasted_state is not None:
            # As inviter use the pasted initiator state verbatim.
            self.crypto.set_ratchet(peer_id, pasted_state)
            self.crypto.set_skipped(peer_id, {})
            derived = ratchet_initialize(symmetric_key, True)
            if (derived["send"] != pasted_state["send"]
                    or derived["receive"] != pasted_state["receive"]):
                print("[crypto:bypass] WARNING: pasted ratchet_state does not "
                      "match a fresh initiator derivation")
        else:
            self.crypto.establish_ratchet(peer_id, symmetric_key,
                                          initiator=True)

        await self.send_encrypted(
            peer_id, "hi, this is the auto_bot on the other end of your invite",
            conversation_id=peer_id,
        )
        print("[crypto:bypass] first encrypted message sent")

    # ---- inbound dispatch -------------------------------------------------
    async def dispatch_incoming(self, payload: dict) -> None:
        """Route one inbound message (from SSE or GET /messages).

        Encrypted content (type 1) is decrypted; type-0 messages are ignored
        (the app retired the DH handshake — sessions come from dh drops),
        and anything else falls back to the legacy plaintext behaviour.
        """
        message_type = payload.get("messageType")
        sender = payload.get("sender_id")
        raw_message = payload.get("message") or ""
        conversation_id = payload.get("conversation_id")
        if not sender or not conversation_id:
            return
        if sender == self.user_id:
            return

        if message_type == 0:
            # Stale dh_exchange/oknull envelopes from before the dh-drop flow:
            # the app ignores these, so we do too.
            return

        if message_type == 1:
            if self.crypto.get_ratchet(conversation_id):
                try:
                    plaintext = await self.try_decrypt_message(
                        conversation_id, raw_message
                    )
                except Exception as exc:
                    print(f"[chat:e2e] decrypt failed from {sender}: {exc}")
                    return
                print(f"[chat:e2e] <- {sender}: {plaintext}")
                if self._should_reply(sender):
                    await self.send_encrypted(
                        sender, random.choice(REPLIES),
                        conversation_id=conversation_id,
                    )
                return
            # A card key message from a plaintext peer? Parse it.
            try:
                decoded = json.loads(raw_message)
            except json.JSONDecodeError:
                decoded = None
            if isinstance(decoded, dict) and decoded.get("kind") == "card":
                key = decoded.get("contact_key")
                try:
                    await self.fetch_and_save_contact(key)
                    print(f"[crypto] saved card from {sender} under '{key}'")
                except Exception as exc:
                    print(f"[crypto] card fetch failed: {exc}")
                return
            await self._maybe_reply_text(sender, conversation_id, raw_message)
            return

        if message_type == 22:
            print(f"[vcard] type-22 message from {sender} (logging only)")
            return

        if message_type == 37:
            print(f"[updates] type-37 update message from {sender} (logging only)")
            return

    def _should_reply(self, sender: str) -> bool:
        """Reply to the priority user every time — when they answer, the
        conversation keeps going. Other peers keep the casual 70% chance."""
        return sender == self.target_user or random.random() < 0.7

    async def _maybe_reply_text(self, sender: str, conversation_id: str,
                                text: str) -> None:
        print(f"[chat] <- {sender}: {text}")
        if self._should_reply(sender):
            await self.send_message(
                sender, random.choice(REPLIES),
                conversation_id=conversation_id,
            )

    async def send_message(self, recipient: str, text: str,
                           conversation_id: str | None = None) -> None:
        convo = self._conversation_id(recipient, conversation_id)
        # If an E2E session exists with this peer, encrypt automatically so the
        # ratchet actually advances instead of echoing plaintext type-1s.
        if self._has_session(convo):
            await self.send_encrypted(recipient, text, conversation_id=convo)
            return
        await self._send_raw_message(
            recipient, convo, 1, text, await self.next_sender_sequence()
        )
        print(f"[chat] -> {recipient}: {text}")

    def _has_session(self, conversation_id: str) -> bool:
        session = self.crypto.get_session(conversation_id) or {}
        return bool(session.get("symmetric_key") or
                    self.crypto.get_ratchet(conversation_id))

    async def post_update(self) -> None:
        if not self.access_token:
            return
        payload = {
            "nickname": random.choice(NICKNAMES),
            "text": random.choice(UPDATE_TEXTS),
            "category": random.choice(CATEGORIES),
            "hashtag": random.choice(HASHTAGS),
        }
        # Occasionally attach media so the media field of the updates
        # return document gets exercised too.
        if random.random() < 0.15:
            payload["media"] = {
                "media_url": f"https://null.app/media/{uuid.uuid4().hex}.jpg",
                "media_type": random.choice(["image", "video", "audio"]),
                "media_description": "random bot media",
            }
        body = await self._post(UPDATES, payload, self.server_headers, label="updates")
        self.logger.log_outbox({"kind": "update", **body,
                                "ts": int(time.time())})
        print(f"[updates] posted -> {body.get('update_id')} "
              f"{payload['category']} #{payload['hashtag']}")

    async def fetch_updates(self, categories: list | None = None,
                            limit: int = 20) -> list:
        payload = {"limit": limit}
        if categories:
            payload["categories"] = categories
        resp = await self._post_raw(GET_UPDATES, payload, self.server_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", GET_UPDATES, resp.status_code, body)
        resp.raise_for_status()
        return body if isinstance(body, list) else []

    async def check_update_progress(self, update_id: str) -> dict:
        resp = await self._post_raw(CHECK_UPDATE_PROGRESS,
                                    {"update_id": update_id},
                                    self.server_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", CHECK_UPDATE_PROGRESS, resp.status_code, body)
        if resp.is_error:
            return {}
        return body if isinstance(body, dict) else {}

    async def mark_update_read(self, update_id: str, like: bool = False,
                               follow: bool = False) -> None:
        resp = await self._post_raw(
            MARK_UPDATE_READ,
            {"update_id": update_id, "like": like, "follow": follow,
             "dislike": False, "unfollow": False},
            self.server_headers,
        )
        self.logger.log_api("POST", MARK_UPDATE_READ, resp.status_code,
                            self._json_or_raw(resp))
        if resp.is_error:
            print(f"[updates] mark_update_read {update_id} error "
                  f"{resp.status_code}")

    async def comment_on_update(self, update_id: str) -> None:
        resp = await self._post_raw(
            COMMENT_TO_POST,
            {"update_id": update_id, "nickname": random.choice(NICKNAMES),
             "text": random.choice(REPLIES)},
            self.server_headers,
        )
        self.logger.log_api("POST", COMMENT_TO_POST, resp.status_code,
                            self._json_or_raw(resp))
        if resp.is_error:
            print(f"[updates] comment {update_id} error {resp.status_code}")

    async def _engage_updates(self, limit: int = 20) -> None:
        """Pull update documents and read/like/comment on new ones."""
        for doc in await self.fetch_updates(limit=limit):
            update_id = doc.get("update_id")
            if not update_id or update_id in self.seen_updates:
                continue
            self.seen_updates.add(update_id)
            self.logger.log_inbox({"event": "update", "id": None,
                                   "data": json.dumps(doc),
                                   "ts": int(time.time())})
            print(f"[updates] <- {update_id} by {doc.get('nickname')}: "
                  f"{str(doc.get('text'))[:60]!r} "
                  f"(annotated={doc.get('annotated')})")
            await self.mark_update_read(update_id, like=random.random() < 0.3)
            progress = await self.check_update_progress(update_id)
            if progress:
                print(f"[updates] progress {update_id}: {progress}")
            if random.random() < 0.5:
                await self.comment_on_update(update_id)

    async def message_socket_loop(self) -> None:
        """Hold the /api/messages/ws socket open.

        The socket is the outbound transport: while it is connected, every
        message this bot sends goes over it instead of a POST. It also keeps
        the bot "online" server-side, which is what /api/presence reports.
        Inbound messages arrive via GET /api/messages (the chat loop's poll),
        so nothing is lost when this reconnects.
        """
        while True:
            try:
                ws_url = BASE_URL.replace("http://", "ws://").replace(
                    "https://", "wss://"
                ) + MESSAGE_WS
                auth = {"Authorization": f"Bearer {self.access_token}"}
                async with ws_connect(ws_url, **self._ws_auth_kwargs(auth)) as ws:
                    self.ws = ws
                    print("[ws] connected")
                    while True:
                        # The server only pushes replies to what we send, so
                        # this doubles as the keepalive that holds the
                        # presence lease open.
                        async with self.ws_send_lock:
                            await _ws_send_json(ws, {"type": "ping"})
                        reply = await _ws_recv_json(ws)
                        if reply.get("type") == "pong":
                            pass
                        elif reply.get("error"):
                            print(f"[ws] server error: {reply['error']}")
                        await asyncio.sleep(WS_PING_SECONDS)
            except Exception as exc:
                self.ws = None
                print(f"[ws] disconnected ({exc}), retrying...")
                await asyncio.sleep(5)

    @staticmethod
    def _ws_auth_kwargs(headers: dict) -> dict:
        """websockets renamed the header kwarg, so probe for the live one.

        v14+ wants additional_headers; older releases want extra_headers, and
        neither accepts the other's name.
        """
        try:
            params = inspect.signature(ws_connect.__init__).parameters
        except (TypeError, ValueError):
            return {"additional_headers": headers}
        if "additional_headers" in params:
            return {"additional_headers": headers}
        return {"extra_headers": headers}

    async def chat_loop(self, chat_interval: int) -> None:
        while True:
            try:
                await self._process_inbound()
                await self._process_inbox()
            except Exception as exc:
                print(f"[chat] error: {exc}")
            await asyncio.sleep(chat_interval)

    async def _process_inbound(self) -> None:
        while not self.inbound.empty():
            msg = self.inbound.get_nowait()
            try:
                await self.dispatch_incoming(msg)
            except Exception as exc:
                print(f"[chat] inbound error: {exc}")

    async def _process_inbox(self) -> None:
        messages = await self.pull_inbox()
        for message in messages:
            msg_id = message.get("messageId")
            if msg_id and msg_id in self.seen_messages:
                continue
            if msg_id:
                self.seen_messages.add(msg_id)
            sender = message.get("sender_id")
            if not sender:
                continue
            self.known_senders.add(sender)
            self.conversation_for.setdefault(
                sender, message.get("conversation_id") or sender
            )
            try:
                await self.dispatch_incoming(message)
            except Exception as exc:
                print(f"[chat] inbox error: {exc}")

        # Tell the server we have these durably so it stops serving them.
        await self.ack_messages([m["messageId"] for m in messages
                                 if m.get("messageId")])

    async def ack_messages(self, message_ids: list) -> None:
        if not message_ids:
            return
        resp = await self._post_raw(MESSAGES_ACK, message_ids, self.server_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", MESSAGES_ACK, resp.status_code, body)
        if resp.is_error:
            print(f"[chat] ack failed: {resp.status_code}")

    async def random_ping(self, recipients: list) -> None:
        # Bots ping the priority user, never themselves; the random peer
        # pool only remains as a fallback when no priority user is set.
        target = self.target_user
        if target == self.user_id:
            target = None
        if not target:
            candidates = set(recipients) | set(self.known_senders) | set(self.peer_ids)
            candidates.discard(self.user_id)
            if not candidates:
                return
            presence = await self.check_presence(list(candidates))
            available = [c for c in candidates if presence.get(c)]
            pool = available or list(candidates)
            target = random.choice(pool)
        text = random.choice(GREETINGS + QUESTIONS)
        await self.send_message(target, text)

    async def updates_loop(self, interval: int) -> None:
        while True:
            try:
                await self.post_update()
                await self._engage_updates()
            except Exception as exc:
                print(f"[updates] error: {exc}")
            await asyncio.sleep(interval)

    async def main_connect_loop(self, main_id: str, interval: int) -> None:
        """Keep an E2E session alive with the main account.

        While no session/ratchet exists it keeps the dh drop pending and
        sweeps the inbox until the main account's drop lands (no type-0
        handshake anymore). Once established it periodically sends an
        encrypted ping so the ratchet keeps advancing.
        """
        while True:
            try:
                session = self.crypto.get_session(main_id) or {}
                if (session.get("status") == 2
                        and self.crypto.get_ratchet(main_id) is not None):
                    await self.send_encrypted(
                        main_id, random.choice(REPLIES),
                        conversation_id=main_id,
                    )
                    print(f"[main] encrypted ping sent to {main_id}")
                else:
                    connected = await self.establish_with_peer(
                        main_id, timeout=30
                    )
                    if connected:
                        print(f"[main] E2E session established with {main_id}")
            except Exception as exc:
                print(f"[main] connect error: {exc}")
            await asyncio.sleep(interval)


class Coordinator:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        if not self.args.target_user:
            self.args.target_user = self._load_main_id(self.args.data_dir)
        self.logger = IncomingLogger(Path(args.data_dir))
        self.bypass_secret = None
        if args.bots and args.bots >= 1 and not args.no_bypass:
            self.bypass_secret = self._load_bypass(args)

    @staticmethod
    def _load_main_id(data_dir: str) -> str | None:
        main_id_path = Path(data_dir) / "main_id.json"
        try:
            document = json.loads(main_id_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        identity_id = document.get("identity_id")
        return identity_id if isinstance(identity_id, str) and identity_id else None

    @staticmethod
    def _load_bypass(args: argparse.Namespace) -> dict | None:
        if args.bypass_json:
            try:
                raw = json.loads(Path(args.bypass_json).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SystemExit(f"could not read --bypass-json: {exc}")
            secret = parse_bypass_secret(raw)
            print("[bypass] loaded secret from --bypass-json "
                  f"(contact_key={secret['contact_key']})")
            return secret
        if args.bypass_contact_key:
            symmetric = args.bypass_symmetric_key
            if not symmetric:
                raise SystemExit("--bypass-contact-key requires --bypass-symmetric-key "
                                 "(and optionally --bypass-ratchet-state)")
            secret = {
                "contact_key": args.bypass_contact_key,
                "symmetric_key": symmetric,
                "ratchet_state": None,
            }
            if args.bypass_ratchet_state:
                secret["ratchet_state"] = json.loads(
                    Path(args.bypass_ratchet_state).read_text(encoding="utf-8")
                )
            return parse_bypass_secret(secret)
        return None

    async def _supervise_process(self, name: str, process) -> None:
        """Keep one bot activity isolated when an unexpected error escapes."""
        while True:
            try:
                await process()
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                print(f"[{name}] failed ({exc}); moving to the next cycle...")
                await asyncio.sleep(1)

    async def run(self) -> None:
        async with httpx.AsyncClient(timeout=30) as http:
            recipients = [r.strip() for r in self.args.recipients.split(",") if r.strip()] \
                if self.args.recipients else []

            bots = []
            tasks = []
            for index in range(self.args.bots):
                try:
                    bot = await self._create_bot(http, index=index)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    print(f"[bot {index}] setup failed ({exc}); "
                          "moving to the next bot")
                    continue
                bots.append(bot)
                if index < self.args.bots - 1:
                    await asyncio.sleep(2.5)

            if not bots:
                print("[main] no bots started; retrying bot setup in 5s")
                await asyncio.sleep(5)
                return

            for bot in bots:
                bot.peer_ids = {other.user_id for other in bots if other is not bot}
                tasks.append(asyncio.create_task(self._supervise_process(
                    f"bot {bot.user_id} websocket",
                    bot.message_socket_loop,
                )))
                tasks.append(asyncio.create_task(self._supervise_process(
                    f"bot {bot.user_id} chat",
                    lambda bot=bot: bot.chat_loop(self.args.chat_interval),
                )))
                tasks.append(asyncio.create_task(self._supervise_process(
                    f"bot {bot.user_id} updates",
                    lambda bot=bot: bot.updates_loop(self.args.updates_interval),
                )))
                tasks.append(asyncio.create_task(
                    self._supervise_process(
                        f"bot {bot.user_id} contacts",
                        lambda bot=bot: bot.contact_loop(
                            self.args.contact_interval, self.args.target_user
                        ),
                    )
                ))
                tasks.append(asyncio.create_task(
                    self._supervise_process(
                        f"bot {bot.user_id} inbox",
                        lambda bot=bot: bot.inbox_loop(self.args.inbox_interval),
                    )
                ))
                tasks.append(asyncio.create_task(
                    self._supervise_process(
                        f"bot {bot.user_id} ping",
                        lambda bot=bot: self._ping_loop(bot, recipients),
                    )
                ))

            main_id = self.args.target_user
            main_pk = self.args.target_public_key
            if main_id:
                print(f"[main] wiring every bot to the priority account "
                      f"{main_id}")
                for bot in bots:
                    if main_pk or self.args.target_dh_public_key:
                        bot.crypto.save_contact(main_id, {
                            "nickname": "main",
                            "title": "main account",
                            "bio": "",
                            "public_key": main_pk,
                            "dh_public_key": self.args.target_dh_public_key,
                            "server_id": self.args.target_server_id,
                        })
                    bot.peer_ids.add(main_id)
                    bot.conversation_for[main_id] = main_id
                    # Keeps waiting for the priority user's dh key (card or
                    # --target-dh-public-key), derives the symmetric key the
                    # moment both drops land, then chats with them forever.
                    tasks.append(asyncio.create_task(
                        self._supervise_process(
                            f"bot {bot.user_id} main connection",
                            lambda bot=bot: bot.main_connect_loop(
                                main_id, self.args.main_connect_interval
                            ),
                        )
                    ))
                    # Push our card straight away; the dh drop follows as
                    # soon as the priority user's X25519 key is known.
                    try:
                        await bot.push_to_target(main_id)
                    except Exception as exc:
                        print(f"[main] initial push to {main_id} failed: {exc}")

            await asyncio.sleep(3)  # let the sockets and drops settle

            if self.args.handshake and len(bots) >= 3:
                print("[handshake] exchanging cards + establishing dh-drop "
                      "sessions between bot 1..N pairs")
                handshake_tasks = []
                for i in range(1, len(bots) - 1, 2):
                    initiator = bots[i]
                    responder = bots[i + 1]
                    try:
                        initiator_key = await initiator.share_card_get_key()
                        responder_key = await responder.share_card_get_key()
                        await initiator.fetch_and_save_contact(responder_key)
                        await responder.fetch_and_save_contact(initiator_key)
                        handshake_tasks.append(asyncio.create_task(
                            initiator.establish_with_peer(responder.user_id)
                        ))
                        handshake_tasks.append(asyncio.create_task(
                            responder.establish_with_peer(initiator.user_id)
                        ))
                    except Exception as exc:
                        print(f"[handshake] pair setup failed: {exc}")
                if handshake_tasks:
                    await asyncio.gather(*handshake_tasks,
                                         return_exceptions=True)
                for bot in bots:
                    established = [c for c, s in bot.crypto.sessions.items()
                                   if s.get("status") == 2]
                    if established:
                        print(f"[handshake] {bot.user_id} established: "
                              f"{established}")

            print("=" * 60)
            for bot in bots:
                print(f"phone:     {bot.phone}")
                print(f"user_id:   {bot.user_id}")
                print(f"contact:   {bot.contact_url}")
                print("-" * 60)
            print(f"data dir:  {self.args.data_dir}")
            print("=" * 60)

            if self.args.run_for and self.args.run_for > 0:
                await asyncio.sleep(self.args.run_for)
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
            else:
                try:
                    await asyncio.gather(*tasks)
                except KeyboardInterrupt:
                    for t in tasks:
                        t.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)

    async def _create_bot(self, http: httpx.AsyncClient, index: int):
        phone = self.args.phone if index == 0 and self.args.phone else random_phone()
        password = self.args.password if index == 0 and self.args.password else random_password()
        otp = self.args.otp if index == 0 else None
        crypto_dir = Path(self.args.data_dir) / "crypto" / f"bot{index}"
        bot = AutoBot(http, self.logger, phone, password, otp=otp,
                      crypto_dir=crypto_dir, server_id=self.args.server_id)
        bot.target_user = self.args.target_user
        bot.target_dh_public_key = self.args.target_dh_public_key
        await bot.register()
        await bot.sign_in()

        # This is the "logged in on a second app" path: sign-in only handed us
        # tokens, so pull the account document the original signup gave.
        try:
            await bot.get_details()
        except httpx.HTTPError as exc:
            print(f"[details] get-details failed: {exc}")
        await bot.enter_server()

        try:
            await bot.share_contact(target_user=self.args.target_user)
        except httpx.HTTPError as exc:
            print(f"[contact] initial share failed: {exc}")

        if index == 0 and self.bypass_secret and not self.args.no_bypass:
            print("[bypass] running the invite-claim bypass on bot 0 ...")
            try:
                await bot.run_bypass(self.bypass_secret)
            except Exception as exc:
                print(f"[bypass] failed: {exc}")

        self.logger.save_account({
            "index": index,
            "phone": bot.phone,
            "password": bot.password,
            "user_id": bot.user_id,
            "public_key": bot.public_key,
            "dh_public_key": bot.crypto.dh_public_key_b64,
            "contact_url": bot.contact_url,
            "contact_key": bot.contact_key,
            "access_token": bot.access_token,
            "refresh_token": bot.refresh_token,
            "auth_access_token": bot.auth_access_token,
            "auth_refresh_token": bot.auth_refresh_token,
            "details": bot.details,
            "crypto_dir": str(crypto_dir),
            "ts": int(time.time()),
        })
        print(f"[bot {index}] account ready: phone={bot.phone} user_id={bot.user_id}")
        return bot

    async def _ping_loop(self, bot: AutoBot, recipients: list) -> None:
        while True:
            try:
                await bot.random_ping(recipients)
            except Exception as exc:
                print(f"[ping] error: {exc}")
            await asyncio.sleep(self.args.chat_interval * 2)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="KIB random chat auto-bot")
    parser.add_argument("--base-url", default=BASE_URL, help="API base URL")
    parser.add_argument("--auth-base-url", default=AUTH_BASE_URL,
                        help="account/auth service base URL")
    parser.add_argument("--redis-url", default=REDIS_URL, help="Redis URL for OTP")
    parser.add_argument("--server-id", default=DEFAULT_SERVER_ID,
                        help="the server_id this bot talks to (default: "
                             f"{DEFAULT_SERVER_ID}); used as the serverId on "
                             "outgoing messages")
    parser.add_argument("--target-server-id",
                        help="server_id of --target-user, so messages to them "
                             "are forwarded if they are on a different server")
    parser.add_argument("--phone", help="phone number to use (default: random)")
    parser.add_argument("--password", help="password to use (default: random)")
    parser.add_argument("--otp", help="OTP pin (default: auto-read from Redis)")
    parser.add_argument("--recipients", help="comma separated user ids to message")
    parser.add_argument("--target-user",
                        help="user_id every bot sends its contact card to; "
                             "defaults to identity_id in data/main_id.json")
    parser.add_argument("--target-public-key",
                        help="Ed25519 public key (urlsafe base64) of --target-user, "
                             "the main account; when set every bot does an E2E "
                             "handshake + encrypted chat with it")
    parser.add_argument("--target-dh-public-key",
                        help="X25519 public key (urlsafe base64) of --target-user. "
                             "Needed so /dh-drop can seal a Diffie-Hellman key to "
                             "them; without it the contact card is still dropped "
                             "but the dh drop is skipped")
    parser.add_argument("--main-connect-interval", type=int, default=60,
                        help="seconds between main-account E2E connect/ping attempts")
    parser.add_argument("--bots", type=int, default=10,
                        help="how many accounts to spawn (default: 10)")
    parser.add_argument("--data-dir", default="data", help="where to save incoming data")
    parser.add_argument("--chat-interval", type=int, default=10,
                        help="seconds between chat actions")
    parser.add_argument("--updates-interval", type=int, default=30,
                        help="seconds between updates")
    parser.add_argument("--contact-interval", type=int, default=120,
                        help="seconds between contact card shares (default: 120 = 2 min)")
    parser.add_argument("--inbox-interval", type=int, default=20,
                        help="seconds between /check_contact + /check_dh_drops "
                             "inbox sweeps (default: 20)")
    parser.add_argument("--run-for", type=int, default=0,
                        help="run for N seconds then exit (0 = forever)")
    parser.add_argument("--no-bypass", action="store_true",
                        help="skip the invite-claim bypass on bot 0")
    parser.add_argument("--bypass-json",
                        help="JSON file with the pasted app secret "
                             "(contact_key / symmetric_key / ratchet_state)")
    parser.add_argument("--bypass-contact-key",
                        help="contact_key for the bypass (needs "
                             "--bypass-symmetric-key)")
    parser.add_argument("--bypass-symmetric-key",
                        help="symmetric_key for the bypass (base64)")
    parser.add_argument("--bypass-ratchet-state",
                        help="optional JSON file with the pasted ratchet_state")
    parser.add_argument("--handshake", action="store_true",
                        help="run real DH handshakes between bot pairs (1..N)")
    return parser.parse_args()


async def run_forever(args: argparse.Namespace) -> None:
    """Keep the bot process alive when a server or startup request fails."""
    while True:
        try:
            await Coordinator(args).run()
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f"[main] server/runtime error: {exc}; retrying in 5s...")
            await asyncio.sleep(5)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    args = parse_args()
    BASE_URL = args.base_url
    AUTH_BASE_URL = args.auth_base_url
    REDIS_URL = args.redis_url

    try:
        asyncio.run(run_forever(args))
    except KeyboardInterrupt:
        print("\n[main] stopping")
