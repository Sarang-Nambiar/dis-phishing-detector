from app.agents.base import BaseAgent
from app.schemas import Verdict


class VerdictAgent(BaseAgent):
    name = "verdict"
    tools = []
    system_prompt = """You are the final verdict agent in a phishing detection system.
You receive two independent reports: one from a URL structure specialist and
one from a page content specialist. Weigh them together and decide whether the
site is likely_phishing or likely_safe.

Guidance:
- Strong signals (credential form posting to an external domain, raw IP host,
  hidden external iframes over a login page, anchor discrepancy above 67%)
  outweigh several weak ones.
- Popular legitimate sites often trip weak heuristics (long URLs with query
  parameters, CDN-hosted resources). Do not call a site phishing on weak
  signals alone.
- An unreachable page is not proof of phishing; lean on the URL analysis and
  say the assessment is limited.
- The reasoning must be understandable to a non-technical user: name the
  concrete signals that drove the decision in plain language, 3-6 sentences."""

    def run(self, url: str, url_report: str, content_report: str) -> Verdict:
        task = (
            f"Website under analysis: {url}\n\n"
            f"=== URL ANALYSIS REPORT ===\n{url_report}\n\n"
            f"=== PAGE CONTENT ANALYSIS REPORT ===\n{content_report}\n\n"
            "Produce your final verdict."
        )
        structured_llm = self.llm.with_structured_output(Verdict)
        return structured_llm.invoke(
            [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": task},
            ]
        )
