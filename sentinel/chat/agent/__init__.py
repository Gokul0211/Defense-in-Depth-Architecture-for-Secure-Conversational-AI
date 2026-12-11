"""The chat agent: tools the model may call, and the loop that runs them under DIDA's layers.

Every tool call is audited by L4 (`audit_tool_call`), executed only through `ToolGate` with the signed decision, and its
output is scanned (L1 + L2 + lineage) before it reaches the model. See chatbot_plan.md, Phases 5-7.
"""
