"""
Regression tests for T-07 (docs/troubleshooting-log.md): the Model dialog
showed "No tiers available for this role." under CHAT & ANALYSIS because the
dialog grouped tiers by the role name 'general' (the chat persona preset),
while the tier catalogue tags chat tiers with 'chat'.

The dialog's groups live in server/static/index.html (`roleGroups`), the
tier roles in engine/model_manager.py (`TIERS`). These tests keep the two in
step in both directions.
"""
import os
import re

from engine.model_manager import TIERS

_INDEX = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "server", "static", "index.html",
)


def _dialog_groups():
    html = open(_INDEX, encoding="utf-8").read()
    block = re.search(r"const roleGroups = \[(.*?)\];", html, re.S)
    assert block, "roleGroups not found in index.html"
    groups = {}
    for key, roles in re.findall(
        r"\{\s*key:\s*'([^']+)'.*?roles:\s*\[([^\]]*)\]", block.group(1), re.S
    ):
        groups[key] = re.findall(r"'([^']+)'", roles)
    assert groups, "no groups parsed from roleGroups"
    return groups


def _tier_roles():
    return {role for info in TIERS.values() for role in info["roles"]}


def test_every_dialog_group_lists_at_least_one_tier():
    tier_roles = _tier_roles()
    empty = [key for key, roles in _dialog_groups().items() if not set(roles) & tier_roles]
    assert not empty, f"dialog groups with no tiers: {empty}"


def test_chat_group_shows_the_chat_tiers():
    chat_roles = set(_dialog_groups()["chat"])
    chat_tiers = [tid for tid, info in TIERS.items() if set(info["roles"]) & chat_roles]
    assert "4b" in chat_tiers and "2b" in chat_tiers, chat_tiers


def test_every_tier_role_appears_in_some_dialog_group():
    shown = {role for roles in _dialog_groups().values() for role in roles}
    missing = _tier_roles() - shown
    assert not missing, f"tier roles not shown in any dialog group: {missing}"
