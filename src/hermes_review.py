"""Run in the owner's Hermes environment. Never accept arbitrary prompts."""
import re
import sys
from pathlib import Path


def main():
    facts = sys.argv[-1]
    if not re.fullmatch(r"class=(system|application|runtime|other) target=(telemetry|other) "
                        r"allows=\d{1,6} blocks=\d{1,6}", facts):
        return 2
    sys.path.insert(0, str(Path.home() / ".hermes/hermes-agent"))
    import hermes_bootstrap  # Activate this installation’s managed dependencies.
    from hermes_cli.env_loader import load_hermes_dotenv
    load_hermes_dotenv()
    from hermes_cli.config import load_config_readonly
    from hermes_cli.runtime_provider import resolve_runtime_provider
    from run_agent import AIAgent
    cfg = load_config_readonly()["model"]
    model = cfg["default"]
    runtime = resolve_runtime_provider(requested=cfg["provider"], target_model=model)
    if runtime.get("api_mode") not in ("chat_completions", "codex_responses", "anthropic_messages", None):
        return 3
    agent = AIAgent(model=model, enabled_toolsets=[], disabled_toolsets=["*"],
                    skip_memory=True, skip_context_files=True, skip_background_review=True,
                    quiet_mode=True, max_iterations=1, save_trajectories=False,
                    **{key: runtime.get(key) for key in ("base_url", "api_key", "provider", "api_mode")})
    if agent.tools or agent.valid_tool_names:
        return 4
    answer = agent.chat("Review one outbound firewall block. Telemetry should stay blocked. "
                        "Unknown purpose or conflicting rules need verification. Only propose "
                        "manual review for a narrow exception when an app function may need it. "
                        "No actions. Respond with exactly one lowercase word: keep, verify, or narrow. "
                        "Facts from default rules and coarse heuristics: " + facts).strip().lower()
    if answer not in ("keep", "verify", "narrow"):
        return 5
    print("decision=" + answer, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
