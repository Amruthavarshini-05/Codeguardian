"""A2A service entry point: uvicorn services.pr_gate_agent.main:app"""
from common.a2a import build_a2a_app

from .agent import SPEC

app = build_a2a_app(SPEC)
