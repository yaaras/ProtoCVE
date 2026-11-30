"""
LLM-based CVE classification using OpenAI API.

Sends CVE descriptions with detected protocols to an LLM,
parses structured JSON responses into Relationship and Origin classes.
Handles rate limiting, retries, and error recovery.
"""

import json
import re
import time
from dataclasses import dataclass

from openai import OpenAI, RateLimitError, APIError, APITimeoutError

from data_utils import (
    CVERecord,
    RELATION_CLASSES,
    ORIGIN_CLASSES,
    sample_few_shot_examples,
)
from prompts import PromptConfig
from prompts.templates import build_messages

SUPPORTED_MODELS = ("o3-mini", "gpt-4o-mini", "gpt-4o", "gpt-4o-mini-2024-07-18", "gpt-4o-2024-08-06")  # dated = pinned snapshots

MAX_RETRIES = 6
BASE_DELAY = 2.0  # seconds, doubles each retry


@dataclass
class ClassificationResult:
    cve_id: str
    protocol: str
    predicted_relation: str
    predicted_origin: str
    predicted_protocols: list[str]
    predicted_protocol: str  # first/primary protocol (backward compat)
    reasoning: str | None
    raw_response: str
    model: str
    prompt_config: str
    success: bool
    error: str | None


class LLMClassifier:
    """Classifies CVEs using OpenAI chat completions."""

    def __init__(
        self,
        model: str = "gpt-4o-mini",
        api_key: str | None = None,
        max_retries: int = MAX_RETRIES,
        request_delay: float = 0.0,
    ):
        if model not in SUPPORTED_MODELS:
            raise ValueError(
                f"Unsupported model: {model}. Supported: {SUPPORTED_MODELS}"
            )
        self.model = model
        self.client = OpenAI(api_key=api_key) if api_key else OpenAI()
        self.max_retries = max_retries
        self.request_delay = request_delay

    def classify(
        self,
        cve_id: str,
        description: str,
        protocol: str,
        config: PromptConfig,
        few_shot_examples: list[CVERecord] | None = None,
        vendor: str = "",
        software: str = "",
    ) -> ClassificationResult:
        """Classify a single CVE."""
        messages = build_messages(
            cve_id=cve_id,
            description=description,
            protocol=protocol,
            use_cot=config.use_cot,
            few_shot_examples=few_shot_examples,
            include_cpe=config.include_cpe,
            vendor=vendor,
            software=software,
        )

        try:
            raw_text = self._call_api(messages)
        except RuntimeError as e:
            return ClassificationResult(
                cve_id=cve_id,
                protocol=protocol,
                predicted_relation="",
                predicted_origin="",
                predicted_protocols=[],
                predicted_protocol="",
                reasoning=None,
                raw_response="",
                model=self.model,
                prompt_config=config.name,
                success=False,
                error=str(e),
            )

        return self._parse_response(
            raw_text=raw_text,
            cve_id=cve_id,
            protocol=protocol,
            config=config,
        )

    def classify_batch(
        self,
        records: list[CVERecord],
        config: PromptConfig,
        few_shot_pool: list[CVERecord] | None = None,
        seed: int = 42,
        progress_callback=None,
    ) -> list[ClassificationResult]:
        """Classify a batch of CVE records.

        For few-shot configs, samples examples from few_shot_pool,
        excluding the current CVE being classified.
        """
        results = []
        total = len(records)

        for i, record in enumerate(records):
            examples = None
            if config.shot_count > 0 and few_shot_pool:
                examples = sample_few_shot_examples(
                    few_shot_pool,
                    n_per_class=config.shot_count,
                    seed=seed,
                    exclude_cve_id=record.cve_id,
                    protocol=record.protocol,
                    example_source=config.example_source,
                )

            result = self.classify(
                cve_id=record.cve_id,
                description=record.description,
                protocol=record.protocol,
                config=config,
                few_shot_examples=examples,
                vendor=record.vendor,
                software=record.software,
            )
            results.append(result)

            if progress_callback:
                progress_callback(i + 1, total, result)

            if self.request_delay > 0 and i < total - 1:
                time.sleep(self.request_delay)

        return results

    def _call_api(self, messages: list[dict]) -> str:
        """Call OpenAI API with exponential backoff retry."""
        last_error = None

        for attempt in range(self.max_retries):
            try:
                kwargs: dict = dict(
                    model=self.model,
                    messages=messages,
                )

                if self.model == "o3-mini":
                    # o3-mini uses max_completion_tokens, no temperature
                    kwargs["max_completion_tokens"] = 2048
                else:
                    kwargs["max_tokens"] = 512
                    kwargs["temperature"] = 0

                response = self.client.chat.completions.create(**kwargs)
                content = response.choices[0].message.content
                if content is None:
                    raise RuntimeError(
                        "Model returned empty content (possible refusal)"
                    )
                return content

            except RateLimitError as e:
                last_error = e
                delay = BASE_DELAY * (2**attempt)
                print(f"  Rate limited, retrying in {delay}s...")
                time.sleep(delay)

            except (APIError, APITimeoutError) as e:
                last_error = e
                delay = BASE_DELAY * (2**attempt)
                print(f"  API error: {e}, retrying in {delay}s...")
                time.sleep(delay)

        raise RuntimeError(
            f"API call failed after {self.max_retries} retries: {last_error}"
        )

    def _parse_response(
        self,
        raw_text: str,
        cve_id: str,
        protocol: str,
        config: PromptConfig,
    ) -> ClassificationResult:
        """Parse LLM JSON response into ClassificationResult."""
        data = None
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            # Strip markdown code fences if present
            cleaned = re.sub(r"```(?:json)?\s*", "", raw_text).strip()
            cleaned = cleaned.rstrip("`").strip()
            try:
                data = json.loads(cleaned)
            except json.JSONDecodeError:
                # Last resort: extract first JSON object via regex
                match = re.search(r"\{.*\}", cleaned, re.DOTALL)
                if match:
                    try:
                        data = json.loads(match.group())
                    except json.JSONDecodeError:
                        pass

        if data is None:
            return ClassificationResult(
                cve_id=cve_id,
                protocol=protocol,
                predicted_relation="",
                predicted_origin="",
                predicted_protocols=[],
                predicted_protocol="",
                reasoning=None,
                raw_response=raw_text,
                model=self.model,
                prompt_config=config.name,
                success=False,
                error="Failed to parse JSON from response",
            )

        relation = data.get("relationship", "").strip()
        origin = data.get("origin", "").strip()
        reasoning = data.get("reasoning")

        # Parse protocol(s): support both "protocols" (list) and "protocol" (string)
        raw_protocols = data.get("protocols", [])
        if isinstance(raw_protocols, str):
            raw_protocols = [raw_protocols]
        if not raw_protocols:
            # Fallback to singular "protocol" field
            single = data.get("protocol", "").strip()
            raw_protocols = [single] if single else []
        predicted_protocols = [
            p.strip() for p in raw_protocols if isinstance(p, str) and p.strip()
        ]
        predicted_protocol = predicted_protocols[0] if predicted_protocols else ""

        # Normalize "Related" -> "Directly Related" for backward compatibility
        if relation.lower() == "related":
            relation = "Directly Related"

        # Case-insensitive matching against valid classes
        for cls in RELATION_CLASSES:
            if relation.lower() == cls.lower():
                relation = cls
                break

        for cls in ORIGIN_CLASSES:
            if origin.lower() == cls.lower():
                origin = cls
                break

        success = relation in RELATION_CLASSES and origin in ORIGIN_CLASSES
        error = (
            None
            if success
            else f"Invalid classes: relation={relation}, origin={origin}"
        )

        return ClassificationResult(
            cve_id=cve_id,
            protocol=protocol,
            predicted_relation=relation,
            predicted_origin=origin,
            predicted_protocols=predicted_protocols,
            predicted_protocol=predicted_protocol,
            reasoning=reasoning,
            raw_response=raw_text,
            model=self.model,
            prompt_config=config.name,
            success=success,
            error=error,
        )
