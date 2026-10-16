# -*- coding: utf-8 -*-
"""The AI Assistant tab pane that no role could open is gone.

Commit 7abf819 replaced the "AI Assistant" tab with the floating assistant
(the copilot drawer) and dropped the tab from every role's tab bar, but left
the pane, its chat code, and a chat-history request on every sign-in. Nothing
could reach any of it. The floating assistant -- the one users have -- is
untouched; it posts to the same /audit/chats/send.
"""
import io
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


def test_the_pane_and_its_code_are_gone():
    for gone in ('id="tab-ai-chat"', 'id="chat-feed-box"', 'id="chat-history-sidebar"', "sendChatMessage()"):
        assert gone not in HTML, gone
    for gone in ("function sendChatMessage(", "function loadChatSessions(", "function selectChatSession(",
                 "function startNewChatSession(", "function clearChatSession(", "function toggleChatSidebar(",
                 "loadChatSessions()", "tab-ai-chat"):
        assert gone not in JS, gone


def test_the_floating_assistant_is_untouched():
    assert 'id="ai-copilot-fab"' in HTML and 'id="copilot-chat-feed"' in HTML
    assert "function toggleCopilotDrawer(" in JS and "/audit/chats/send" in JS
