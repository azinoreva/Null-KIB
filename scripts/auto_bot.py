#!/usr/bin/env python3
"""
KIB auto-bot.

Creates an account with a randomly generated phone number, saves every piece of
incoming data (API responses + SSE messages) to disk, obtains an access token,
opens an SSE subscription, then runs random chat + update loops.

Usage:
    python scripts/auto_bot.py [--recipients id1,id2] [--companions 1] [--run-for 300]
"""

import argparse
import asyncio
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

BASE_URL = os.getenv("BOT_BASE_URL", "http://127.0.0.1:8000")
REDIS_URL = os.getenv("BOT_REDIS_URL", "redis://localhost:6379")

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
    "just another random update from the auto bot, nothing to see here",
    "the bot is alive and chatting! random thought of the day.",
    "tapping keys and posting updates, feeling productive.",
    "kib update: bots do sleep, but this one doesn't.",
    "random status: looking for meaningful conversations.",
    "the sun is shining and the stream is flowing.",
    "testing updates pipeline from a generated account.",
    "hello world, again. posting from auto_bot.",
    "if you can read this, the SSE stream works.",
    "random hashtag soup, warm bowl of updates incoming.",
]

CREATE_USER_PREPROCESS = "/api/create-new-user-preprocess"
CREATE_USER_POSTPROCESS = "/api/create-new-user-postprocess"
SIGN_IN = "/api/sign-in"
SUBSCRIBE = "/api/subscribe"
MESSAGE = "/api/message"
MESSAGES = "/api/messages"
PRESENCE = "/api/presence"
UPDATES = "/api/updates"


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
                 phone: str, password: str, otp: str | None = None):
        self.http = http
        self.logger = logger
        self.phone = phone
        self.password = password
        self.otp_override = otp
        self.user_id = None
        self.access_token = None
        self.refresh_token = None
        self.seen_messages = set()
        self.conversation_for = {}
        self.sender_sequence = 0
        self.inbound: asyncio.Queue = asyncio.Queue()
        self.last_event_id = None
        self.known_senders = set()

    @property
    def auth_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.access_token}"}

    async def next_sender_sequence(self) -> int:
        self.sender_sequence += 1
        return self.sender_sequence

    async def _post_raw(self, path: str, payload: dict,
                        headers: dict | None = None) -> httpx.Response:
        return await self.http.post(BASE_URL + path, json=payload,
                                    headers=headers or {})

    async def _post(self, path: str, payload: dict, headers: dict | None = None,
                    label: str | None = None) -> dict:
        resp = await self._post_raw(path, payload, headers)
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
        created = await self._post(
            CREATE_USER_POSTPROCESS,
            {
                "phone_number": self.phone,
                "pin": str(pin),
                "password": self.password,
                "encrypted_blob": f"#{self.password}#",
            },
            label="register",
        )
        self.user_id = created["user_id"]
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
            "Could not obtain the OTP automatically. Pass --otp <pin>."
        )

    async def sign_in(self) -> dict:
        doc = await self._post(
            SIGN_IN,
            {"phone_number": self.phone, "password": self.password},
            label="sign-in",
        )
        self.access_token = doc["access_token"]
        self.refresh_token = doc["refresh_token"]
        return doc

    async def pull_inbox(self) -> list:
        return await self._get(MESSAGES, self.auth_headers, label="inbox")

    async def check_presence(self, user_ids: list) -> dict:
        resp = await self._post_raw(PRESENCE, user_ids, self.auth_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", PRESENCE, resp.status_code, body)
        return body

    async def send_message(self, recipient: str, text: str,
                           conversation_id: str | None = None) -> None:
        convo = conversation_id or self.conversation_for.get(
            recipient, generate_conversation_id(recipient)
        )
        self.conversation_for[recipient] = convo
        payload = {
            "recipient_ids": [{"userId": recipient}],
            "messageId": str(uuid.uuid4()),
            "logicalId": str(uuid.uuid4()),
            "conversationId": convo,
            "messageType": 1,
            "message": text,
            "messageOrder": 0,
            "nonce": uuid.uuid4().hex,
            "senderSequence": await self.next_sender_sequence(),
        }
        resp = await self._post_raw(MESSAGE, payload, self.auth_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", MESSAGE, resp.status_code, body)
        resp.raise_for_status()
        self.logger.log_outbox({"kind": "message", "recipient": recipient,
                                "conversation_id": convo, "text": text,
                                "ts": int(time.time())})
        print(f"[chat] -> {recipient}: {text}")

    async def post_update(self) -> None:
        if not self.access_token:
            return
        payload = {
            "nickname": random.choice(NICKNAMES),
            "text": random.choice(UPDATE_TEXTS),
            "category": random.choice(CATEGORIES),
            "hashtag": random.choice(HASHTAGS),
        }
        resp = await self._post_raw(UPDATES, payload, self.auth_headers)
        body = self._json_or_raw(resp)
        self.logger.log_api("POST", UPDATES, resp.status_code, body)
        self.logger.log_outbox({"kind": "update", **body,
                                "ts": int(time.time())})
        print(f"[updates] posted -> {payload['category']} #{payload['hashtag']}")
        resp.raise_for_status()

    async def subscribe(self) -> None:
        while True:
            try:
                headers = dict(self.auth_headers)
                if self.last_event_id:
                    headers["Last-Event-ID"] = self.last_event_id
                async with self.http.stream(
                    "GET", BASE_URL + SUBSCRIBE, headers=headers
                ) as resp:
                    if resp.status_code == 409:
                        print("[sse] already connected elsewhere, retrying...")
                        await asyncio.sleep(5)
                        continue
                    resp.raise_for_status()
                    print("[sse] connected")
                    buffer = []
                    async for line in resp.aiter_lines():
                        if line == "":
                            evt = self._parse_sse_block(buffer)
                            buffer = []
                            if evt and evt.get("data"):
                                await self._handle_event(evt)
                        else:
                            buffer.append(line)
            except httpx.HTTPError as exc:
                print(f"[sse] error: {exc}")
                await asyncio.sleep(5)

    @staticmethod
    def _parse_sse_block(lines: list) -> dict:
        event = {}
        for line in lines:
            if line.startswith("event: "):
                event["event"] = line[7:].strip()
            elif line.startswith("data: "):
                event["data"] = line[6:].strip()
            elif line.startswith("id: "):
                event["id"] = line[4:].strip()
        return event

    async def _handle_event(self, evt: dict) -> None:
        self.logger.log_inbox({"event": evt.get("event"),
                               "id": evt.get("id"),
                               "data": evt.get("data"),
                               "ts": int(time.time())})
        print(f"[sse] event={evt.get('event')} id={evt.get('id')}")
        if evt.get("event") == "message" and evt.get("data"):
            try:
                payload = json.loads(evt["data"])
            except json.JSONDecodeError:
                return
            msg_id = payload.get("messageId")
            sender = payload.get("sender_id")
            self.last_event_id = evt.get("id")
            if msg_id:
                self.seen_messages.add(msg_id)
            if sender:
                self.known_senders.add(sender)
                self.conversation_for[sender] = payload.get("conversation_id") \
                    or self.conversation_for.get(sender)
            await self.inbound.put(payload)

    async def chat_loop(self, chat_interval: int) -> None:
        while True:
            try:
                await self._process_inbound()
                await self._process_inbox()
            except httpx.HTTPError as exc:
                print(f"[chat] error: {exc}")
            await asyncio.sleep(chat_interval)

    async def _process_inbound(self) -> None:
        while not self.inbound.empty():
            msg = self.inbound.get_nowait()
            if msg.get("messageType") in (0, 1, 5, 7, 12):
                reply_text = random.choice(REPLIES)
                await self.send_message(
                    msg["sender_id"], reply_text,
                    conversation_id=msg.get("conversation_id"),
                )

    async def _process_inbox(self) -> None:
        for message in await self.pull_inbox():
            msg_id = message.get("messageId")
            if msg_id and msg_id in self.seen_messages:
                continue
            if msg_id:
                self.seen_messages.add(msg_id)
            sender = message.get("sender_id")
            if not sender:
                continue
            self.known_senders.add(sender)
            reply_text = random.choice(REPLIES)
            await self.send_message(
                sender, reply_text,
                conversation_id=message.get("conversation_id"),
            )

    async def random_ping(self, recipients: list) -> None:
        candidates = recipients or list(self.known_senders)
        if not candidates:
            return
        presence = await self.check_presence(candidates)
        available = [c for c in candidates if presence.get(c)]
        pool = available or candidates
        target = random.choice(pool)
        text = random.choice(GREETINGS + QUESTIONS)
        await self.send_message(target, text)

    async def updates_loop(self, interval: int) -> None:
        while True:
            try:
                await self.post_update()
            except httpx.HTTPError as exc:
                print(f"[updates] error: {exc}")
            await asyncio.sleep(interval)


class CompanionBot:
    """An extra account that randomly messages the main bot."""

    def __init__(self, bot: AutoBot, target_user_id: str):
        self.bot = bot
        self.target_user_id = target_user_id
        self.target_convo = generate_conversation_id(target_user_id)

    async def chatter(self, interval: int) -> None:
        while True:
            try:
                text = random.choice(GREETINGS + QUESTIONS + AGREEMENTS)
                await self.bot.send_message(
                    self.target_user_id, text,
                    conversation_id=self.target_convo,
                )
            except httpx.HTTPError as exc:
                print(f"[companion] error: {exc}")
            await asyncio.sleep(random.uniform(interval, interval * 3))


class Coordinator:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.logger = IncomingLogger(Path(args.data_dir))

    async def run(self) -> None:
        async with httpx.AsyncClient(timeout=30) as http:
            tasks = []
            main_bot = await self._create_bot(http, kind="main")

            recipients = [r.strip() for r in self.args.recipients.split(",") if r.strip()] \
                if self.args.recipients else []

            tasks.append(asyncio.create_task(main_bot.subscribe()))
            tasks.append(asyncio.create_task(main_bot.chat_loop(self.args.chat_interval)))
            tasks.append(asyncio.create_task(main_bot.updates_loop(self.args.updates_interval)))
            tasks.append(asyncio.create_task(self._ping_loop(main_bot, recipients)))

            for _ in range(self.args.companions):
                companion = await self._create_bot(http, kind="companion",
                                                   target_user_id=main_bot.user_id)
                print(f"[main] companion started chatting with {main_bot.user_id}")
                tasks.append(asyncio.create_task(companion.chatter(self.args.chat_interval)))

            print("=" * 60)
            print(f"phone:     {main_bot.phone}")
            print(f"user_id:   {main_bot.user_id}")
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

    async def _create_bot(self, http: httpx.AsyncClient, kind: str,
                          target_user_id: str | None = None):
        phone = self.args.phone if kind == "main" and self.args.phone else random_phone()
        password = self.args.password if kind == "main" and self.args.password else random_password()
        otp = self.args.otp if kind == "main" else None
        bot = AutoBot(http, self.logger, phone, password, otp=otp)
        await bot.register()
        await bot.sign_in()

        doc = {
            "kind": kind,
            "phone": bot.phone,
            "password": bot.password,
            "user_id": bot.user_id,
            "access_token": bot.access_token,
            "refresh_token": bot.refresh_token,
            "ts": int(time.time()),
        }
        self.logger.save_account(doc)
        print(f"[{kind}] account ready: phone={bot.phone} user_id={bot.user_id}")

        if kind == "companion":
            return CompanionBot(bot, target_user_id)
        return bot

    async def _ping_loop(self, main_bot: AutoBot, recipients: list) -> None:
        while True:
            try:
                await main_bot.random_ping(recipients)
            except httpx.HTTPError as exc:
                print(f"[ping] error: {exc}")
            await asyncio.sleep(self.args.chat_interval * 2)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="KIB random chat auto-bot")
    parser.add_argument("--base-url", default=BASE_URL, help="API base URL")
    parser.add_argument("--redis-url", default=REDIS_URL, help="Redis URL for OTP")
    parser.add_argument("--phone", help="phone number to use (default: random)")
    parser.add_argument("--password", help="password to use (default: random)")
    parser.add_argument("--otp", help="OTP pin (default: auto-read from Redis)")
    parser.add_argument("--recipients", help="comma separated user ids to message")
    parser.add_argument("--companions", type=int, default=0,
                        help="how many extra accounts to chat with (default: 0)")
    parser.add_argument("--data-dir", default="data", help="where to save incoming data")
    parser.add_argument("--chat-interval", type=int, default=10,
                        help="seconds between chat actions")
    parser.add_argument("--updates-interval", type=int, default=30,
                        help="seconds between updates")
    parser.add_argument("--run-for", type=int, default=0,
                        help="run for N seconds then exit (0 = forever)")
    return parser.parse_args()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    args = parse_args()
    BASE_URL = args.base_url
    REDIS_URL = args.redis_url

    try:
        asyncio.run(Coordinator(args).run())
    except KeyboardInterrupt:
        print("\n[main] stopping")