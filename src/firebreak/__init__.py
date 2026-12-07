"""Firebreak — prompt-injection firewall для LLM-агентов."""

from firebreak.detectors import Source, load_detector
from firebreak.guard import Action, Decision, Firebreak, Policy

__version__ = "0.1.0"
__all__ = ["Action", "Decision", "Firebreak", "Policy", "Source", "load_detector"]
