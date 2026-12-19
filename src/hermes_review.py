"""Run in the owner's Hermes environment. Never accept arbitrary prompts."""
import re
import sys
from pathlib import Path


def valid_diagnosis(facts):
    from discovery import FIELDS
    base=(r"diagnosis class=(system|application|runtime|other) target=(unverified|other) "
          r"allows=\d{1,6} blocks=\d{1,6} attempts=\d{1,8} "
          r"service=(logging|settings|development|repository|tunnel|ai_service|unconfirmed) rule=(confirmed|uncertain)")
    extra="".join(f" {name}=("+"|".join(map(re.escape,values))+")" for name,values in FIELDS.items())
    return bool(re.fullmatch(base+"(?:"+extra+")?",facts))


def main():
    facts = sys.argv[-1]
    combined = facts.startswith("review ")
    if combined:
        facts = facts[7:]
    diagnosis = facts.startswith("diagnosis ")
    if diagnosis:
        if not valid_diagnosis(facts):
            return 2
    elif not re.fullmatch(r"class=(system|application|runtime|other) target=(unverified|other) "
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
    if diagnosis:
        format_hint = ("First line exactly keep, verify, or narrow. Keep for a confirmed intentional "
                       "block, verify for uncertain purpose or conflicts, narrow if a specific exception "
                       "may be needed. Second line is your explanation. Never grant access. " if combined else "")
        answer = agent.chat(format_hint +
            "Analyze a blocked connection. In two short Korean sentences, first explain what type of "
            "app or helper this appears to be and why it might contact this service. Then say which "
            "specific feature might fail and what symptom to check. Speak directly to its owner. "
            "Kind is an app category. Source name or local_ai is a weak guess. The hint is a host "
            "label, never proof. Signature only describes code signing. If multiple services or "
            "conflicting evidence, state the uncertainty. A shared interpreter need not identify "
            "the calling app. If purpose is unclear say so, do not invent a story or developer. "
            "A tunnel utility might establish or maintain a connection, not necessarily a model call. "
            "For service=repository consider checking for new commits or synchronizing a remote "
            "repository. Mention the repository and a concrete symptom. No exact operation is known. "
            "For service=tunnel consider remote tool discovery and calls. For service=ai_service "
            "the exact feature is unknown. Do not assume a chat or a model request. "
            "A service may cover only some attempts. Do not assert payloads or count unique tasks. "
            "Rule counts are not verdicts. Unknown destinations cannot be assumed diagnostic. "
            "Do not suggest allowing, changing rules, restarting, or executing commands. "
            "No names, URLs, commands, markup, English or IDs. Maximum 240 characters. " + facts
        ).strip()
        if combined:
            verdict, _, answer = answer.partition("\n")
            if verdict.strip() not in ("keep","verify","narrow"):
                return 5
            print("decision="+verdict.strip(),flush=True)
        answer = answer.strip().replace("\n"," ")
        if not re.fullmatch(r"[가-힣0-9 .,!?()·]{10,260}",answer):
            return 0 if combined else 5
        print("report="+answer,flush=True)
        return 0
    answer = agent.chat("Review one outbound firewall block. An unverified target has unknown purpose. Do not assume diagnostics. "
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
