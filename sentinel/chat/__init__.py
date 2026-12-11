"""Chatbot support code for the console's Chat tab (generation settings, history window, streaming, memory, tools).

The security pipeline itself stays in sentinel/app.py (`_chat_prepare` / `_chat_finish`); this package holds the parts
that do not decide anything about safety, so they can be tested without model weights.
"""
