from __future__ import annotations

import hmac
import hashlib
from typing import Any, Literal

from pydantic import BaseModel, Field

from .impact import ChangeImpactRequest, ChangeImpactResult, decide_policy


class CheckBinding(BaseModel):
    provider: Literal["github", "gitlab"]
    headSha: str
    checkName: str = "lineagekit/impact"
    installationId: str | None = None


class WebhookEvent(BaseModel):
    provider: Literal["github", "gitlab"]
    deliveryId: str
    headSha: str
    signature: str | None = None
    rawBody: bytes = b""
    action: str | None = None


class CheckRunResult(BaseModel):
    accepted: bool
    headSha: str
    conclusion: Literal["success", "failure", "neutral"] | None = None
    reasonCodes: list[str] = Field(default_factory=list)
    impact: ChangeImpactResult | None = None


_SEEN_DELIVERIES: set[str] = set()


def reset_delivery_dedupe() -> None:
    _SEEN_DELIVERIES.clear()


def verify_webhook_signature(
    provider: Literal["github", "gitlab"],
    raw_body: bytes,
    signature: str | None,
    secret: str,
) -> bool:
    if not secret:
        return False
    if provider == "github":
        if not signature or not signature.startswith("sha256="):
            return False
        digest = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(signature, f"sha256={digest}")
    # GitLab token equality
    return bool(signature) and hmac.compare_digest(signature, secret)


def bind_check_to_head(binding: CheckBinding, event_head_sha: str) -> list[str]:
    reasons: list[str] = []
    if binding.headSha != event_head_sha:
        reasons.append("STALE_HEAD_SHA")
    if len(binding.headSha) < 7:
        reasons.append("INVALID_HEAD_SHA")
    return reasons


def evaluate_check(
    *,
    event: WebhookEvent,
    binding: CheckBinding,
    impact_request: ChangeImpactRequest,
    webhook_secret: str,
) -> CheckRunResult:
    delivery_key = f"{event.provider}:{event.deliveryId}"
    if delivery_key in _SEEN_DELIVERIES:
        return CheckRunResult(
            accepted=False,
            headSha=event.headSha,
            reasonCodes=["DUPLICATE_DELIVERY"],
        )
    _SEEN_DELIVERIES.add(delivery_key)

    if not verify_webhook_signature(event.provider, event.rawBody, event.signature, webhook_secret):
        return CheckRunResult(
            accepted=False,
            headSha=event.headSha,
            reasonCodes=["INVALID_SIGNATURE"],
        )

    stale = bind_check_to_head(binding, event.headSha)
    if stale:
        return CheckRunResult(accepted=False, headSha=event.headSha, reasonCodes=stale)

    # Never authorize a different revision than the bound head.
    if impact_request.headRevision != binding.headSha:
        return CheckRunResult(
            accepted=False,
            headSha=event.headSha,
            reasonCodes=["IMPACT_HEAD_MISMATCH"],
        )

    impact = decide_policy(impact_request)
    if impact.policyDecision == "PASS":
        conclusion: Literal["success", "failure", "neutral"] = "success"
    elif impact.policyDecision == "BLOCK":
        conclusion = "failure"
    else:
        conclusion = "neutral"
    return CheckRunResult(
        accepted=True,
        headSha=event.headSha,
        conclusion=conclusion,
        reasonCodes=impact.reasonCodes,
        impact=impact,
    )
