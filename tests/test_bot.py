"""Bot-level tests of the /verify handler with fake Discord objects."""
import asyncio
import logging
import re

import discord
import pytest

import bot
from app.store import Registry, UsedCodes
from app.verify import Result

ROLE_ID, MOD_ID = 111, 222
PEPPER = b"k" * 32


class FakeRole:
    def __init__(self, id):
        self.id = id


class FakeMember:
    def __init__(self, id, fail_add=False):
        self.id = id
        self.roles = []
        self.mention = f"<@{id}>"
        self.fail_add = fail_add

    async def add_roles(self, role, reason=None):
        if self.fail_add:
            raise discord.HTTPException(type("R", (), {"status": 403, "reason": "x"})(), "no perms")
        self.roles.append(role)


class FakeChannel:
    def __init__(self):
        self.sent = []

    async def send(self, content, **kw):
        self.sent.append(content)


class FakeClient:
    def __init__(self, channel):
        self.channel = channel

    def get_channel(self, id):
        return self.channel if id == MOD_ID else None


class FakeGuild:
    def get_role(self, id):
        return FakeRole(id) if id == ROLE_ID else None


class FakeResponse:
    def __init__(self):
        self.deferred = None

    async def defer(self, ephemeral=False, thinking=False):
        self.deferred = {"ephemeral": ephemeral}


class FakeFollowup:
    def __init__(self):
        self.sent = []

    async def send(self, content, ephemeral=False):
        self.sent.append((content, ephemeral))


class FakeInteraction:
    def __init__(self, member, channel):
        self.user = member
        self.guild = FakeGuild()
        self.client = FakeClient(channel)
        self.response = FakeResponse()
        self.followup = FakeFollowup()


class FakeAttachment:
    def __init__(self, data=b"%PDF-fake", content_type="application/pdf", size=None):
        self._data = data
        self.content_type = content_type
        self.size = len(data) if size is None else size
        self.reads = 0

    async def read(self):
        self.reads += 1
        return self._data

    async def save(self, *a, **k):  # must never be called
        raise AssertionError("Attachment.save() must not be used")


@pytest.fixture
def env(tmp_path):
    channel = FakeChannel()
    deps = bot.Deps(role_id=ROLE_ID, mod_channel_id=MOD_ID,
                    registry=Registry(str(tmp_path / "s.db"), PEPPER), used=UsedCodes(PEPPER))
    return deps, channel


def call(deps, channel, result, member=None, attachment=None):
    deps.verify = lambda data: result
    member = member or FakeMember(1)
    inter = FakeInteraction(member, channel)
    out = asyncio.run(bot.handle_verify(inter, attachment or FakeAttachment(), deps))
    assert inter.response.deferred == {"ephemeral": True}
    assert all(eph for _, eph in inter.followup.sent)
    return out, member, inter


ACCEPT = Result("accepted", "ok", am="1099999", replay_key="SIG1")


def test_accepted_adds_role(env):
    deps, ch = env
    out, member, inter = call(deps, ch, ACCEPT)
    assert out == "accepted:ok"
    assert [r.id for r in member.roles] == [ROLE_ID]
    assert ch.sent == []
    assert deps.registry.count() == 1


def test_review_posts_to_mod_channel(env):
    deps, ch = env
    out, member, inter = call(deps, ch, Result("review", "not_undergraduate"))
    assert out == "review:not_undergraduate"
    assert member.roles == []
    assert ch.sent == ["<@1> needs manual review: not_undergraduate"]


def test_mod_channel_failure_still_replies_to_user(env, caplog):
    deps, ch = env

    async def broken_send(*a, **k):
        raise RuntimeError("mod channel unavailable")

    ch.send = broken_send
    caplog.set_level(logging.INFO)
    out, member, inter = call(deps, ch, Result("review", "not_undergraduate"))
    assert out == "review:not_undergraduate"
    assert inter.followup.sent == [(bot.MESSAGES["review"], True)]
    assert any("mod_notify_failed_RuntimeError" in r.getMessage() for r in caplog.records)


def test_rejected_gives_plain_reason(env):
    deps, ch = env
    out, member, inter = call(deps, ch, Result("rejected", "stale"))
    assert out == "rejected:stale"
    assert member.roles == [] and ch.sent == []
    from app import config
    assert f"older than {config.max_age_text()}" in inter.followup.sent[0][0]


def test_replay_of_same_document_rejected(env):
    deps, ch = env
    call(deps, ch, ACCEPT, member=FakeMember(1))
    out, member, _ = call(deps, ch, Result("accepted", "ok", am="1088888", replay_key="SIG1"),
                          member=FakeMember(2))
    assert out == "rejected:replay"
    assert member.roles == []


def test_same_student_number_second_account_goes_to_mods(env):
    deps, ch = env
    call(deps, ch, ACCEPT, member=FakeMember(1))
    out, member, _ = call(deps, ch, Result("accepted", "ok", am="1099999", replay_key="SIG2"),
                          member=FakeMember(2))
    assert out == "review:already_registered"
    assert member.roles == []
    assert ch.sent == ["<@2> needs manual review: already_registered"]


def test_already_verified_member_skips_everything(env):
    deps, ch = env
    m = FakeMember(1)
    m.roles.append(FakeRole(ROLE_ID))
    att = FakeAttachment()
    out, _, _ = call(deps, ch, ACCEPT, member=m, attachment=att)
    assert out == "rejected:already_verified" and att.reads == 0


def test_too_large_not_read(env):
    deps, ch = env
    att = FakeAttachment(size=2_000_000)
    out, _, _ = call(deps, ch, ACCEPT, attachment=att)
    assert out == "rejected:too_large" and att.reads == 0


def test_wrong_content_type_not_read(env):
    deps, ch = env
    att = FakeAttachment(content_type="image/png")
    out, _, _ = call(deps, ch, ACCEPT, attachment=att)
    assert out == "rejected:not_pdf" and att.reads == 0


def test_role_failure_rolls_back(env):
    deps, ch = env
    out, _, _ = call(deps, ch, ACCEPT, member=FakeMember(1, fail_add=True))
    assert out.startswith("error:")
    assert deps.registry.count() == 0
    out, member, _ = call(deps, ch, ACCEPT, member=FakeMember(1))
    assert out == "accepted:ok"


def test_verifier_crash_is_contained(env):
    deps, ch = env

    def boom(_):
        raise RuntimeError("secret content 1099999")
    deps.verify = boom
    inter = FakeInteraction(FakeMember(1), ch)
    out = asyncio.run(bot.handle_verify(inter, FakeAttachment(), deps))
    assert out == "error:RuntimeError"


def test_logs_contain_only_status_and_reason(env, caplog):
    deps, ch = env
    caplog.set_level(logging.DEBUG)
    call(deps, ch, ACCEPT)
    call(deps, ch, Result("review", "expired"), member=FakeMember(3))
    msgs = [r.getMessage() for r in caplog.records if r.name == "verify"]
    assert len(msgs) == 2
    assert all(re.fullmatch(r"verify status=\w+ reason=\w+", m) for m in msgs)
    assert not any("1099999" in m or "SIG1" in m for m in msgs)


def test_every_reason_code_has_a_message():
    import inspect
    from app import verify
    codes = set(re.findall(r'_Reject\("(\w+)"\)', inspect.getsource(verify)))
    codes |= {"too_large", "not_pdf"}
    assert codes <= set(bot.MESSAGES)



class _Perms:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _PRole:
    def __init__(self, pos, managed=False):
        self.position = pos
        self.managed = managed

    def is_default(self):
        return False

    def __lt__(self, other):
        return self.position < other.position


class _Me:
    def __init__(self, manage, top_pos):
        self.guild_permissions = _Perms(manage_roles=manage)
        self.top_role = _PRole(top_pos)


class _Chan:
    def __init__(self, view, send):
        self._p = _Perms(view_channel=view, send_messages=send)

    def permissions_for(self, member):
        return self._p


class _Guild:
    def __init__(self, me, role, chan):
        self.me, self._role, self._chan = me, role, chan

    def get_role(self, rid):
        return self._role if rid == ROLE_ID else None

    def get_channel(self, cid):
        return self._chan if cid == MOD_ID else None


def test_preflight_all_good():
    g = _Guild(_Me(True, 5), _PRole(1), _Chan(True, True))
    assert all(bot.preflight(g, ROLE_ID, MOD_ID).values())


def test_preflight_spots_role_order_and_missing_permission():
    g = _Guild(_Me(False, 1), _PRole(3), _Chan(True, False))
    f = bot.preflight(g, ROLE_ID, MOD_ID)
    assert not f["manage_roles"] and not f["role_below_bot"] and not f["mod_channel_send"]
    assert f["role_found"] and f["mod_channel_view"]


def test_preflight_wrong_ids():
    g = _Guild(_Me(True, 5), _PRole(1), _Chan(True, True))
    f = bot.preflight(g, 999, 998)
    assert not f["role_found"] and not f["mod_channel_found"]



def test_preflight_flags_bot_role_used_as_student_role():
    g = _Guild(_Me(True, 5), _PRole(1, managed=True), _Chan(True, True))
    assert not bot.preflight(g, ROLE_ID, MOD_ID)["role_assignable"]
