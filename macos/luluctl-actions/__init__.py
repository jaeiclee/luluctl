"""Thin Hermes Socket Mode adapter. No additional listener or credentials."""
import asyncio
import json
from pathlib import Path


async def decision(ack, body, action):
    await ack()
    if body.get("type") != "block_actions" or len(body.get("actions", [])) != 1:
        return
    item = dict(dm=body["channel"]["id"], user=body["user"]["id"],
                ts=body["message"]["ts"], key=action["value"], action=action["action_id"])
    home = Path.home()
    proc = await asyncio.create_subprocess_exec(
        str(home/".hermes/hermes-agent/venv/bin/python"), "-I", "-B",
        str(home/"Applications/luluctl.app/Contents/Resources/cli.pyz"), "_button",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL)
    try:
        await asyncio.wait_for(proc.communicate(json.dumps(item).encode()), timeout=145)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()


def register(ctx):
    for name in ("luluctl_keep_v2","luluctl_investigate_v2","luluctl_mac_v3",
                 "luluctl_dismiss_v3","luluctl_restore_v3","luluctl_allow_v4"):
        ctx.register_slack_action_handler(name,decision)
