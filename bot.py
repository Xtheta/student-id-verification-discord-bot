"""Student verification bot for Greek universities: one slash command, /verify <pdf>.

Logs status and reason codes only. Never logs, stores, or echoes document contents.
"""
from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

import discord
from discord import app_commands

from app import config
from app.store import Registry, UsedCodes, academic_year
from app.verify import ACCEPTED, REJECTED, REVIEW, Result, verify_pdf

log = logging.getLogger("verify")

MESSAGES = {
    "ok": "Verified. You now have the student role.",
    "already_verified": "You are already verified.",
    "too_large": "That file is larger than 1 MB, so it is not a Gov.gr Academic ID PDF.",
    "not_pdf": "Please attach the PDF file downloaded from Gov.gr Wallet.",
    "malformed": "That file could not be read as a PDF.",
    "no_signature": "That PDF has no digital signature. Download the Academic ID PDF from Gov.gr Wallet, not a scan or screenshot.",
    "multiple_signatures": "That PDF has been altered (extra signatures).",
    "signature_unverifiable": "The signature on that PDF could not be checked.",
    "signature_broken": "The PDF was modified after it was signed.",
    "untrusted_chain": "The PDF is not signed through the Greek government's trusted certificate chain.",
    "not_whole_file": "The PDF was modified after it was signed (content added after the signature).",
    "wrong_signer": "The PDF is not signed by the Ministry of Digital Governance.",
    "timestamp_missing": "The PDF has no trusted timestamp.",
    "timestamp_untrusted": "The PDF's timestamp could not be trusted.",
    "signing_time_missing": "The PDF has no signing time.",
    "revoked": "The certificate that signed this PDF has been revoked.",
    "timestamp_revoked": "The certificate behind this PDF's timestamp has been revoked.",
    "wrong_issuing_ca": "The PDF is not sealed through the Ministry's qualified eSeal service.",
    "timestamp_wrong_issuing_ca": "The PDF's timestamp is not from APED's qualified timestamping service.",
    "stale": "That PDF is older than {max_age}. Download a fresh copy from Gov.gr Wallet and try again right away.",
    "time_in_future": "The PDF's signing time is in the future. Check your device clock and download it again.",
    "time_mismatch": "The PDF's signing time and timestamp disagree.",
    "replay": "That exact file has already been used. Download a fresh copy from Gov.gr Wallet.",
    "already_registered": "This student number is already linked to another Discord account. A moderator has been notified and will contact you.",
    "review": "Your document is valid but needs a quick manual check. A moderator has been notified.",
    "error": "Something went wrong on our side. Please try again in a minute.",
}


@dataclass
class Deps:
    role_id: int
    mod_channel_id: int
    registry: Registry
    used: UsedCodes
    verify: Callable[[bytes], Result] = verify_pdf
    lock: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(1))


def _log(status: str, reason: str) -> None:
    log.info("verify status=%s reason=%s", status, reason)


async def _notify_mods(interaction: discord.Interaction, deps: Deps, reason: str) -> None:
    """Post a manual-review alert to the moderator channel without crashing if unavailable."""
    try:
        channel = interaction.client.get_channel(deps.mod_channel_id)
        if channel is None:
            channel = await interaction.client.fetch_channel(deps.mod_channel_id)
        await channel.send(
            f"{interaction.user.mention} needs manual review: {reason}",
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except Exception as e:
        _log("error", f"mod_notify_failed_{type(e).__name__}")


def _check_attachment_meta(attachment: discord.Attachment) -> Result | None:
    """Validate attachment size and MIME type before reading any bytes into memory."""
    if attachment.size > config.MAX_BYTES:
        return Result(REJECTED, "too_large")
    mime = (attachment.content_type or "").split(";")[0].strip().lower()
    if mime != "application/pdf":
        return Result(REJECTED, "not_pdf")
    return None


async def handle_verify(
    interaction: discord.Interaction,
    attachment: discord.Attachment,
    deps: Deps,
) -> str:
    """Handle a /verify invocation. Returns '<status>:<reason>' (used by tests)."""
    await interaction.response.defer(ephemeral=True, thinking=True)
    reply = interaction.followup.send

    member = interaction.user
    role = interaction.guild.get_role(deps.role_id)
    if role is None:
        _log("error", "role_missing")
        await reply(MESSAGES["error"], ephemeral=True)
        return "error:role_missing"

    if any(r.id == deps.role_id for r in getattr(member, "roles", [])):
        await reply(MESSAGES["already_verified"], ephemeral=True)
        return "rejected:already_verified"

    async with deps.lock:
        result = _check_attachment_meta(attachment)
        if result is None:
            data = await attachment.read()  # memory only; never Attachment.save()
            try:
                result = await asyncio.to_thread(deps.verify, data)
            except Exception as e:
                _log("error", type(e).__name__)
                await reply(MESSAGES["error"], ephemeral=True)
                return f"error:{type(e).__name__}"
            finally:
                del data

        if result.status == REJECTED:
            _log(REJECTED, result.reason)
            template = MESSAGES.get(result.reason, "Verification failed.")
            await reply(template.format(max_age=config.max_age_text()), ephemeral=True)
            return f"rejected:{result.reason}"

        if result.status == REVIEW:
            _log(REVIEW, result.reason)
            await _notify_mods(interaction, deps, result.reason)
            await reply(MESSAGES["review"], ephemeral=True)
            return f"review:{result.reason}"

        assert result.status == ACCEPTED and result.am and result.replay_key
        if not deps.used.claim(result.replay_key):
            _log(REJECTED, "replay")
            await reply(MESSAGES["replay"], ephemeral=True)
            return "rejected:replay"

        year = academic_year(datetime.now(timezone.utc).date())
        if not deps.registry.register(result.am, year):
            _log(REVIEW, "already_registered")
            await _notify_mods(interaction, deps, "already_registered")
            await reply(MESSAGES["already_registered"], ephemeral=True)
            return "review:already_registered"

        try:
            await member.add_roles(role, reason="Student verification")
        except Exception as e:  # roll back on any failure, not only Discord HTTP errors
            deps.registry.unregister(result.am)
            deps.used.release(result.replay_key)
            if isinstance(e, discord.HTTPException):
                _log("error", f"add_role_failed_{e.status}_{getattr(e, 'code', 0)}")
            else:
                _log("error", f"add_role_failed_{type(e).__name__}")
            await reply(MESSAGES["error"], ephemeral=True)
            return f"error:{type(e).__name__}"

    _log(ACCEPTED, "ok")
    await reply(MESSAGES["ok"], ephemeral=True)
    return "accepted:ok"


def preflight(guild, role_id: int, mod_channel_id: int) -> dict[str, bool]:
    """Check whether the bot has the required roles, hierarchy, and channel permissions."""
    me = guild.me
    role = guild.get_role(role_id)
    channel = guild.get_channel(mod_channel_id)
    perms = channel.permissions_for(me) if channel is not None else None
    return {
        "role_found": role is not None,
        "role_assignable": role is not None and not role.managed and not role.is_default(),
        "manage_roles": bool(me.guild_permissions.manage_roles),
        "role_below_bot": role is not None and role < me.top_role,
        "mod_channel_found": channel is not None,
        "mod_channel_view": bool(perms and perms.view_channel),
        "mod_channel_send": bool(perms and perms.send_messages),
    }


@app_commands.command(
    name="verify",
    description="Verify your student status with your Gov.gr Wallet Academic ID PDF",
)
@app_commands.describe(pdf="Academic ID PDF freshly downloaded from Gov.gr Wallet")
@app_commands.guild_only()
@app_commands.checks.cooldown(1, 30.0, key=lambda i: i.user.id)
async def verify_command(interaction: discord.Interaction, pdf: discord.Attachment) -> None:
    await handle_verify(interaction, pdf, interaction.client.deps)


class VerifyBot(discord.Client):
    def __init__(self, deps: Deps, guild_id: int):
        intents = discord.Intents.none()
        intents.guilds = True  # role and channel cache only; no message content or member list
        super().__init__(intents=intents)
        self.deps = deps
        self.guild_id = guild_id
        self.tree = app_commands.CommandTree(self)
        self.tree.on_error = self._on_tree_error

    async def setup_hook(self) -> None:
        guild = discord.Object(id=self.guild_id)
        self.tree.add_command(verify_command, guild=guild)
        await self.tree.sync(guild=guild)
        log.info("ready: /verify registered in the configured server")

    async def on_ready(self) -> None:
        guild = self.get_guild(self.guild_id)
        if guild is None:
            log.warning("preflight guild_found=0 (check GUILD_ID and that the bot is in the server)")
            return
        flags = preflight(guild, self.deps.role_id, self.deps.mod_channel_id)
        log.info("preflight " + " ".join(f"{k}={int(v)}" for k, v in flags.items()))
        role = guild.get_role(self.deps.role_id)
        me = guild.me
        log.info(
            "preflight positions student=%s bot_top=%s bot_top_is_everyone=%d bot_roles=%d",
            getattr(role, "position", None),
            me.top_role.position,
            int(me.top_role.is_default()),
            len(me.roles),
        )
        if not all(flags.values()):
            log.warning("preflight: fix the 0 flags above before /verify can work")

    async def _on_tree_error(self, interaction: discord.Interaction, error: Exception) -> None:
        if isinstance(error, app_commands.CommandOnCooldown):
            msg = f"Please wait {error.retry_after:.0f}s before trying again."
        else:
            _log("error", type(error).__name__)
            msg = MESSAGES["error"]
        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise SystemExit(f"Missing required environment variable: {name}")
    return val


def _require_int_env(name: str) -> int:
    raw = _require_env(name)
    try:
        return int(raw)
    except ValueError:
        raise SystemExit(f"{name} must be an integer ID (got {raw!r})")


def _pepper() -> bytes:
    raw = _require_env("PEPPER")
    try:
        pepper = bytes.fromhex(raw)
    except ValueError:
        raise SystemExit(
            "PEPPER must be hex (generate one with: "
            "python3 -c 'import secrets;print(secrets.token_hex(32))')"
        )
    if len(pepper) < 32:
        raise SystemExit("PEPPER must be at least 32 bytes (64 hex characters)")
    return pepper


def main() -> None:
    from dotenv import load_dotenv

    load_dotenv(os.environ.get("ENV_FILE", ".env"))
    config.set_max_age_minutes(os.environ.get("MAX_AGE_MINUTES"))
    try:
        config.set_eligibility(
            roles=os.environ.get("ALLOWED_ROLES"),
            university=os.environ.get("UNIVERSITY"),
            department=os.environ.get("DEPARTMENT"),
        )
    except ValueError as e:
        raise SystemExit(str(e))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("discord").setLevel(logging.WARNING)
    logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
    logging.getLogger("pyhanko_certvalidator").setLevel(logging.CRITICAL)

    config.default_trust()  # fail fast if any pinned certificate fingerprint does not match
    pepper = _pepper()
    db_path = os.environ.get("DB_PATH", "data/students.sqlite3")
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)

    try:
        registry = Registry(db_path, pepper)
    except ValueError as e:  # e.g. PEPPER differs from the one the database was made with
        raise SystemExit(str(e))
    deps = Deps(
        role_id=_require_int_env("STUDENT_ROLE_ID"),
        mod_channel_id=_require_int_env("MOD_CHANNEL_ID"),
        registry=registry,
        used=UsedCodes(pepper, ttl=config.replay_ttl_seconds()),
    )
    bot = VerifyBot(deps, guild_id=_require_int_env("GUILD_ID"))
    bot.run(_require_env("DISCORD_TOKEN"), log_handler=None)


if __name__ == "__main__":
    main()
