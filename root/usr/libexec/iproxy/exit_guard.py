"""Opt-in egress allowlist guard. Observations are not identity guarantees."""
import ipaddress
import secrets
import time


def public_ip(value):
    try:
        if not isinstance(value,str):return None
        ip = ipaddress.ip_address(value)
        return str(ip) if ip.is_global and not ip.is_multicast and not ip.is_reserved and '%' not in value else None
    except (ValueError, TypeError):
        return None


class Guard:
    def __init__(self, approved=None):
        self.approved = public_ip(approved)
        self.invalidate()

    def invalidate(self, reason='等待当前线路出口检测'):
        self.current = None
        self.challenge = None
        self.route = None
        self.stamp = None
        self.observed_at = None
        self.reason = reason

    def observe(self, route, result, now=None):
        ip = public_ip((result.get('geo') or {}).get('ip')) if result.get('ok') else None
        # A periodic check must not invalidate a click on the same fresh observation.
        # The supervisor checks freshness before each observation.
        prior = self.challenge if self.route == route and self.current == ip else None
        self.invalidate('无法确认公网出口，保持锁定')
        if ip is None:
            return
        self.current = ip
        self.route = route
        self.stamp = int(time.time())
        self.observed_at = time.monotonic() if now is None else now
        if ip == self.approved:
            self.reason = '出口与已确认地址一致'
        else:
            self.challenge = prior or secrets.token_hex(16)
            self.reason = '公网出口变化，等待确认' if self.approved else '首次检测，等待确认出口'

    def fresh(self, route, max_age, now=None):
        now = time.monotonic() if now is None else now
        return bool(route and self.route == route and self.observed_at is not None and 0 <= now-self.observed_at <= max_age)

    def allowed(self, route, max_age, now=None):
        return bool(self.current and self.current == self.approved and self.fresh(route,max_age,now))

    def approve(self, token, route, max_age, persist, now=None):
        if not self.challenge or not isinstance(token,str) or not secrets.compare_digest(self.challenge,token):
            return False
        if not self.current or not self.fresh(route,max_age,now):
            return False
        persist(self.current)
        self.approved = self.current
        self.challenge = None
        self.reason = '本次出口已手动确认'
        return True

    def status(self, route, max_age, now=None):
        valid = self.fresh(route,max_age,now)
        return dict(enabled=True, blocked=not self.allowed(route,max_age,now), approved=self.approved,
                    current=self.current if valid else None, stamp=self.stamp if valid else None,
                    challenge=self.challenge if valid else None,
                    reason=self.reason if valid or not self.current else '出口检测已过期，等待重新确认')
