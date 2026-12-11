"""Synthetic 2,000-event stream generator with planted multi-step ATO campaigns."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from mekoshield.models import SecurityEvent


@dataclass(frozen=True)
class AccountProfile:
    account_id: str
    home_country: str
    home_city: str
    home_ip_prefix: str
    primary_device_id: str
    primary_fingerprint: str
    user_agent: str
    typical_amount_usd: float


@dataclass(frozen=True)
class PlantedCampaignSpec:
    campaign_id: str
    account_id: str
    attack_pattern: str
    steps: list[int]
    attacker_country: str
    attacker_city: str
    attacker_ip: str
    attacker_device_id: str
    attacker_fingerprint: str
    attacker_ua: str


_HOME_LOCATIONS = [
    ("US", "San Francisco", "198.51.100"),
    ("US", "New York", "203.0.113"),
    ("IN", "Bengaluru", "49.207.14"),
    ("GB", "London", "81.2.69"),
    ("DE", "Berlin", "85.214.132"),
    ("CA", "Toronto", "99.224.18"),
    ("SG", "Singapore", "118.200.44"),
]

_ATTACKER_LOCATIONS = [
    ("RU", "Novosibirsk", "185.220.101.42"),
    ("RO", "Bucharest", "89.33.194.17"),
    ("NG", "Lagos", "197.210.55.91"),
    ("VN", "Ho Chi Minh City", "171.244.19.83"),
    ("BR", "Sao Paulo", "177.71.14.205"),
]

_BENIGN_UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/128.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edge/128.0",
]

_ATTACKER_UAS = [
    "HeadlessChrome/129.0.6668.70 Linux x86_64",
    "python-requests/2.32.3 curl/8.5.0",
    "Mozilla/5.0 (X11; Linux x86_64) TorBrowser/13.5",
]


def generate_event_stream(
    total_events: int = 2000,
    num_accounts: int = 80,
    num_campaigns: int = 18,
    seed: int = 42,
) -> tuple[list[SecurityEvent], dict[str, AccountProfile], list[PlantedCampaignSpec]]:
    """Generate a deterministic synthetic stream of logins, devices, resets, and transactions."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)

    profiles: dict[str, AccountProfile] = {}
    for i in range(num_accounts):
        acc_id = f"acc_{1000 + i}"
        country, city, ip_prefix = _HOME_LOCATIONS[i % len(_HOME_LOCATIONS)]
        profiles[acc_id] = AccountProfile(
            account_id=acc_id,
            home_country=country,
            home_city=city,
            home_ip_prefix=ip_prefix,
            primary_device_id=f"dev_home_{i:03d}",
            primary_fingerprint=f"fp_home_{i:03d}_trusted",
            user_agent=_BENIGN_UAS[i % len(_BENIGN_UAS)],
            typical_amount_usd=round(rng.uniform(45.0, 280.0), 2),
        )

    # Plant multi-step ATO campaigns distributed cleanly across the stream
    patterns = [
        "credential_stuffing_to_drain",
        "sim_swap_mfa_bypass",
        "session_hijack_lateral",
        "low_and_slow_recon",
    ]
    campaigns: list[PlantedCampaignSpec] = []
    reserved_steps: dict[int, tuple[PlantedCampaignSpec, int]] = {}

    victim_accounts = rng.sample(list(profiles.keys()), min(num_campaigns, num_accounts))
    stride = max(60, (total_events - 120) // max(1, num_campaigns))

    for idx, acc_id in enumerate(victim_accounts):
        start_step = 45 + idx * stride
        # Each campaign spans 4 steps separated by 4-9 events so early detection can be measured
        gap1 = rng.randint(4, 7)
        gap2 = rng.randint(4, 8)
        gap3 = rng.randint(4, 8)
        steps = [
            start_step,
            start_step + gap1,
            start_step + gap1 + gap2,
            start_step + gap1 + gap2 + gap3,
        ]
        if steps[-1] >= total_events:
            continue

        atk_country, atk_city, atk_ip = _ATTACKER_LOCATIONS[idx % len(_ATTACKER_LOCATIONS)]
        spec = PlantedCampaignSpec(
            campaign_id=f"camp_{idx + 1:02d}",
            account_id=acc_id,
            attack_pattern=patterns[idx % len(patterns)],
            steps=steps,
            attacker_country=atk_country,
            attacker_city=atk_city,
            attacker_ip=atk_ip,
            attacker_device_id=f"dev_rogue_{idx + 1:02d}",
            attacker_fingerprint=f"fp_emu_headless_{idx + 1:02d}",
            attacker_ua=_ATTACKER_UAS[idx % len(_ATTACKER_UAS)],
        )
        campaigns.append(spec)
        for phase_idx, st in enumerate(steps):
            reserved_steps[st] = (spec, phase_idx)

    account_ids = list(profiles.keys())
    events: list[SecurityEvent] = []

    for step in range(1, total_events + 1):
        ts = (base_time + timedelta(seconds=step * 22)).isoformat()
        event_id = f"evt_{step:05d}"

        if step in reserved_steps:
            spec, phase_idx = reserved_steps[step]
            prof = profiles[spec.account_id]
            events.append(_build_attack_event(event_id, step, ts, spec, prof, phase_idx))
            continue

        # Normal background traffic
        acc_id = rng.choice(account_ids)
        prof = profiles[acc_id]
        roll = rng.random()

        # Occasional benign anomaly (e.g. legitimate user typo or normal travel) to test FP rate
        if roll < 0.012:
            # Benign failed password attempt from home device/IP
            events.append(
                SecurityEvent(
                    event_id=event_id,
                    step=step,
                    timestamp=ts,
                    account_id=acc_id,
                    event_type="login",
                    ip_address=f"{prof.home_ip_prefix}.{rng.randint(10, 200)}",
                    country=prof.home_country,
                    city=prof.home_city,
                    device_id=prof.primary_device_id,
                    device_fingerprint=prof.primary_fingerprint,
                    user_agent=prof.user_agent,
                    success=False,
                )
            )
        elif roll < 0.025:
            # Benign password reset from trusted device and home location
            events.append(
                SecurityEvent(
                    event_id=event_id,
                    step=step,
                    timestamp=ts,
                    account_id=acc_id,
                    event_type="password_reset",
                    ip_address=f"{prof.home_ip_prefix}.{rng.randint(10, 200)}",
                    country=prof.home_country,
                    city=prof.home_city,
                    device_id=prof.primary_device_id,
                    device_fingerprint=prof.primary_fingerprint,
                    user_agent=prof.user_agent,
                    success=True,
                )
            )
        elif roll < 0.45:
            events.append(
                SecurityEvent(
                    event_id=event_id,
                    step=step,
                    timestamp=ts,
                    account_id=acc_id,
                    event_type="transaction",
                    ip_address=f"{prof.home_ip_prefix}.{rng.randint(10, 200)}",
                    country=prof.home_country,
                    city=prof.home_city,
                    device_id=prof.primary_device_id,
                    device_fingerprint=prof.primary_fingerprint,
                    user_agent=prof.user_agent,
                    amount_usd=round(prof.typical_amount_usd * rng.uniform(0.5, 1.45), 2),
                    recipient_account=f"merchant_{rng.randint(100, 199)}",
                    success=True,
                )
            )
        else:
            events.append(
                SecurityEvent(
                    event_id=event_id,
                    step=step,
                    timestamp=ts,
                    account_id=acc_id,
                    event_type="login",
                    ip_address=f"{prof.home_ip_prefix}.{rng.randint(10, 200)}",
                    country=prof.home_country,
                    city=prof.home_city,
                    device_id=prof.primary_device_id,
                    device_fingerprint=prof.primary_fingerprint,
                    user_agent=prof.user_agent,
                    success=True,
                )
            )

    return events, profiles, campaigns


def _build_attack_event(
    event_id: str,
    step: int,
    ts: str,
    spec: PlantedCampaignSpec,
    prof: AccountProfile,
    phase_idx: int,
) -> SecurityEvent:
    pattern = spec.attack_pattern

    if pattern == "credential_stuffing_to_drain":
        if phase_idx == 0:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="login",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=False,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="probe",
            )
        if phase_idx == 1:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="device_change",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="device_hijack",
            )
        if phase_idx == 2:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="mfa_reset",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="credential_reset",
            )
        return SecurityEvent(
            event_id=event_id,
            step=step,
            timestamp=ts,
            account_id=spec.account_id,
            event_type="transaction",
            ip_address=spec.attacker_ip,
            country=spec.attacker_country,
            city=spec.attacker_city,
            device_id=spec.attacker_device_id,
            device_fingerprint=spec.attacker_fingerprint,
            user_agent=spec.attacker_ua,
            amount_usd=round(prof.typical_amount_usd * 16.5, 2),
            recipient_account=f"mule_acct_{spec.campaign_id}",
            success=True,
            is_attack=True,
            campaign_id=spec.campaign_id,
            campaign_phase="drain",
            is_takeover_terminal=True,
        )

    if pattern == "sim_swap_mfa_bypass":
        if phase_idx == 0:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="device_change",
                ip_address=f"{prof.home_ip_prefix}.241",
                country=prof.home_country,
                city=prof.home_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="device_hijack",
            )
        if phase_idx == 1:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="password_reset",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="credential_reset",
            )
        if phase_idx == 2:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="mfa_reset",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="credential_reset",
            )
        return SecurityEvent(
            event_id=event_id,
            step=step,
            timestamp=ts,
            account_id=spec.account_id,
            event_type="transaction",
            ip_address=spec.attacker_ip,
            country=spec.attacker_country,
            city=spec.attacker_city,
            device_id=spec.attacker_device_id,
            device_fingerprint=spec.attacker_fingerprint,
            user_agent=spec.attacker_ua,
            amount_usd=round(prof.typical_amount_usd * 14.0, 2),
            recipient_account=f"mule_acct_{spec.campaign_id}",
            success=True,
            is_attack=True,
            campaign_id=spec.campaign_id,
            campaign_phase="drain",
            is_takeover_terminal=True,
        )

    if pattern == "session_hijack_lateral":
        if phase_idx == 0:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="login",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=prof.primary_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="probe",
            )
        if phase_idx == 1:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="device_change",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="device_hijack",
            )
        if phase_idx == 2:
            return SecurityEvent(
                event_id=event_id,
                step=step,
                timestamp=ts,
                account_id=spec.account_id,
                event_type="password_reset",
                ip_address=spec.attacker_ip,
                country=spec.attacker_country,
                city=spec.attacker_city,
                device_id=spec.attacker_device_id,
                device_fingerprint=spec.attacker_fingerprint,
                user_agent=spec.attacker_ua,
                success=True,
                is_attack=True,
                campaign_id=spec.campaign_id,
                campaign_phase="credential_reset",
            )
        return SecurityEvent(
            event_id=event_id,
            step=step,
            timestamp=ts,
            account_id=spec.account_id,
            event_type="transaction",
            ip_address=spec.attacker_ip,
            country=spec.attacker_country,
            city=spec.attacker_city,
            device_id=spec.attacker_device_id,
            device_fingerprint=spec.attacker_fingerprint,
            user_agent=spec.attacker_ua,
            amount_usd=round(prof.typical_amount_usd * 19.0, 2),
            recipient_account=f"mule_acct_{spec.campaign_id}",
            success=True,
            is_attack=True,
            campaign_id=spec.campaign_id,
            campaign_phase="drain",
            is_takeover_terminal=True,
        )

    # low_and_slow_recon
    if phase_idx == 0:
        return SecurityEvent(
            event_id=event_id,
            step=step,
            timestamp=ts,
            account_id=spec.account_id,
            event_type="login",
            ip_address=spec.attacker_ip,
            country=spec.attacker_country,
            city=spec.attacker_city,
            device_id=prof.primary_device_id,
            device_fingerprint=prof.primary_fingerprint,
            user_agent=spec.attacker_ua,
            success=False,
            is_attack=True,
            campaign_id=spec.campaign_id,
            campaign_phase="probe",
        )
    if phase_idx == 1:
        return SecurityEvent(
            event_id=event_id,
            step=step,
            timestamp=ts,
            account_id=spec.account_id,
            event_type="mfa_reset",
            ip_address=spec.attacker_ip,
            country=spec.attacker_country,
            city=spec.attacker_city,
            device_id=spec.attacker_device_id,
            device_fingerprint=spec.attacker_fingerprint,
            user_agent=spec.attacker_ua,
            success=True,
            is_attack=True,
            campaign_id=spec.campaign_id,
            campaign_phase="credential_reset",
        )
    if phase_idx == 2:
        return SecurityEvent(
            event_id=event_id,
            step=step,
            timestamp=ts,
            account_id=spec.account_id,
            event_type="transaction",
            ip_address=spec.attacker_ip,
            country=spec.attacker_country,
            city=spec.attacker_city,
            device_id=spec.attacker_device_id,
            device_fingerprint=spec.attacker_fingerprint,
            user_agent=spec.attacker_ua,
            amount_usd=round(prof.typical_amount_usd * 2.4, 2),
            recipient_account=f"mule_acct_{spec.campaign_id}",
            success=True,
            is_attack=True,
            campaign_id=spec.campaign_id,
            campaign_phase="probe",
        )
    return SecurityEvent(
        event_id=event_id,
        step=step,
        timestamp=ts,
        account_id=spec.account_id,
        event_type="transaction",
        ip_address=spec.attacker_ip,
        country=spec.attacker_country,
        city=spec.attacker_city,
        device_id=spec.attacker_device_id,
        device_fingerprint=spec.attacker_fingerprint,
        user_agent=spec.attacker_ua,
        amount_usd=round(prof.typical_amount_usd * 18.0, 2),
        recipient_account=f"mule_acct_{spec.campaign_id}",
        success=True,
        is_attack=True,
        campaign_id=spec.campaign_id,
        campaign_phase="drain",
        is_takeover_terminal=True,
    )
