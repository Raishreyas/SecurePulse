"""Comprehensive tests for login rate limiting, atomic reservations, and safe capacity handling (Phase 10C-4D.2).

Covers:
- Atomic reservation acquisition and in-flight tracking.
- Maximum 2 concurrent attempts per IP (3rd rejected with 429).
- Reservation release across all outcomes: success, wrong password, unknown user, inactive account, unexpected exceptions.
- Fail-closed store capacity (rejecting new IPs when full without evicting active cooldowns or active failures).
- In-flight entries protected from eviction at capacity.
- Expired inactive entries pruned to make room.
- Existing IP can still authenticate when store is at capacity.
- Concurrent HTTP login requests respect in-flight limits (deterministic synchronization via Barrier/Event).
- 5 failed attempts allowed (401), 6th blocked with 429.
- Pre-verification rejection: verify_password is NOT called when blocked.
- Success resets failure count.
- Failures counted for non-existent users, wrong passwords, inactive accounts, empty usernames.
- IP isolation across different client addresses.
- Sliding window expiration via mock clock.
- Cooldown expiration via mock clock.
- Header spoofing immunity (X-Forwarded-For ignored).
- Missing client IP fallback bucket.
- Thread-safe concurrency.
"""
import asyncio
import threading
import time
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import Session

from app.core.rate_limiter import LoginRateLimiter, ReservationResult, login_rate_limiter
from app.core.security import hash_password
from app.db.database import get_db
from app.main import app
from app.models.user import User


class FakeClock:
    """Injectable deterministic clock for rate limiter testing."""
    def __init__(self, initial_time: float = 1000.0):
        self.current_time = initial_time

    def __call__(self) -> float:
        return self.current_time

    def advance(self, seconds: float) -> None:
        self.current_time += seconds


@pytest.fixture
def fake_clock():
    clock = FakeClock()
    original_time_func = login_rate_limiter.time_func
    login_rate_limiter.time_func = clock
    yield clock
    login_rate_limiter.time_func = original_time_func


@pytest.fixture
def setup_users():
    """Create active and inactive test users in the test database."""
    db_gen = app.dependency_overrides[get_db]()
    db = next(db_gen)
    try:
        active_user = User(
            username="admin_user",
            hashed_password=hash_password("SuperSecret123!"),
            is_active=True,
        )
        inactive_user = User(
            username="inactive_user",
            hashed_password=hash_password("InactivePass123!"),
            is_active=False,
        )
        db.add(active_user)
        db.add(inactive_user)
        db.commit()
    finally:
        try:
            next(db_gen)
        except StopIteration:
            pass


# ============================================================================
# Core Rate Limiting & Cooldown Tests
# ============================================================================

@pytest.mark.anyio
async def test_five_failures_allowed_sixth_returns_429(setup_users, fake_clock):
    """Test that 5 failed attempts return 401, but the 6th returns 429."""
    transport = ASGITransport(app=app, client=("192.168.1.10", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # First 5 attempts fail with 401
        for i in range(5):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": f"wrong_{i}"},
            )
            assert res.status_code == 401
            assert res.json()["detail"] == "Invalid username or password"

        # 6th attempt must be rejected with 429
        res6 = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "wrong_6"},
        )
        assert res6.status_code == 429
        assert res6.json()["detail"] == "Too many login attempts. Please try again later."


@pytest.mark.anyio
async def test_blocked_request_skips_argon2_verification(setup_users, fake_clock):
    """Ensure verify_password is never called once client IP is blocked (Argon2 starvation defense)."""
    transport = ASGITransport(app=app, client=("192.168.1.20", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Exhaust 5 attempts
        for i in range(5):
            await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "wrong_pass"},
            )

        # 6th attempt is blocked. Mock verify_password to assert 0 calls.
        with patch("app.api.v1.auth.verify_password") as mock_verify:
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "SuperSecret123!"},
            )
            assert res.status_code == 429
            mock_verify.assert_not_called()


@pytest.mark.anyio
async def test_successful_login_clears_failure_count(setup_users, fake_clock):
    """A successful login must reset failure tracking for that client IP."""
    transport = ASGITransport(app=app, client=("192.168.1.30", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 4 failed attempts
        for _ in range(4):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "wrong_password"},
            )
            assert res.status_code == 401

        # Successful login resets state
        res_ok = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "SuperSecret123!"},
        )
        assert res_ok.status_code == 200
        assert "access_token" in res_ok.json()

        # Next 4 failed attempts still succeed in returning 401 without being blocked
        for _ in range(4):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "wrong_again"},
            )
            assert res.status_code == 401


@pytest.mark.anyio
async def test_unknown_username_counts_as_failure(setup_users, fake_clock):
    """Failed login with unknown username counts towards rate limit."""
    transport = ASGITransport(app=app, client=("192.168.1.40", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for _ in range(5):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "non_existent_user", "password": "some_password"},
            )
            assert res.status_code == 401

        # 6th attempt is blocked
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "non_existent_user", "password": "some_password"},
        )
        assert res.status_code == 429


@pytest.mark.anyio
async def test_inactive_account_counts_as_failure(setup_users, fake_clock):
    """Login attempt on inactive account counts towards rate limit."""
    transport = ASGITransport(app=app, client=("192.168.1.50", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for _ in range(5):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "inactive_user", "password": "InactivePass123!"},
            )
            assert res.status_code == 401

        # 6th attempt is blocked
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "inactive_user", "password": "InactivePass123!"},
        )
        assert res.status_code == 429


@pytest.mark.anyio
async def test_empty_username_counts_as_failure(setup_users, fake_clock):
    """Login attempt with empty/whitespace username counts towards rate limit."""
    transport = ASGITransport(app=app, client=("192.168.1.55", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for _ in range(5):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "   ", "password": "some_password"},
            )
            assert res.status_code == 401

        # 6th attempt is blocked
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "   ", "password": "some_password"},
        )
        assert res.status_code == 429


@pytest.mark.anyio
async def test_different_client_ips_have_independent_limits(setup_users, fake_clock):
    """Blocking client A does not block client B."""
    transport_a = ASGITransport(app=app, client=("10.0.0.1", 1111))
    transport_b = ASGITransport(app=app, client=("10.0.0.2", 2222))

    async with AsyncClient(transport=transport_a, base_url="http://test") as client_a:
        for _ in range(5):
            await client_a.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "bad"},
            )
        # Client A is blocked
        res_a = await client_a.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "bad"},
        )
        assert res_a.status_code == 429

    # Client B should NOT be blocked
    async with AsyncClient(transport=transport_b, base_url="http://test") as client_b:
        res_b = await client_b.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "SuperSecret123!"},
        )
        assert res_b.status_code == 200


@pytest.mark.anyio
async def test_sliding_window_expiration(setup_users, fake_clock):
    """Failures older than window_seconds (300s) expire and do not trigger cooldown."""
    transport = ASGITransport(app=app, client=("192.168.1.60", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 3 failures at t=1000
        for _ in range(3):
            await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "bad"},
            )

        # Advance clock by 301 seconds (past 300s window)
        fake_clock.advance(301.0)

        # 3 more failures at t=1301. Total in current window = 3, so not blocked.
        for _ in range(3):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "bad"},
            )
            assert res.status_code == 401


@pytest.mark.anyio
async def test_cooldown_expiration_permits_new_attempts(setup_users, fake_clock):
    """After 5 failures, advancing clock past cooldown_seconds (300s) clears block."""
    transport = ASGITransport(app=app, client=("192.168.1.70", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Trigger block with 5 failures
        for _ in range(5):
            await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "bad"},
            )

        # Verify blocked at t=1000
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "bad"},
        )
        assert res.status_code == 429

        # Advance past 300s cooldown
        fake_clock.advance(301.0)

        # After cooldown, login attempts are accepted again
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "SuperSecret123!"},
        )
        assert res.status_code == 200


@pytest.mark.anyio
async def test_x_forwarded_for_is_ignored_for_rate_limiting(setup_users, fake_clock):
    """Client cannot bypass rate limits by spoofing X-Forwarded-For headers."""
    transport = ASGITransport(app=app, client=("192.168.1.80", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Send 5 failed requests each claiming a different X-Forwarded-For header
        for i in range(5):
            res = await client.post(
                "/api/v1/auth/login",
                headers={"X-Forwarded-For": f"10.99.99.{i}"},
                json={"username": "admin_user", "password": "bad"},
            )
            assert res.status_code == 401

        # 6th request with yet another header must STILL be blocked because actual client IP is tracked
        res = await client.post(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": "8.8.8.8"},
            json={"username": "admin_user", "password": "bad"},
        )
        assert res.status_code == 429


@pytest.mark.anyio
async def test_missing_client_ip_falls_back_to_default_bucket(setup_users, fake_clock):
    """Requests with None client IP use fallback bucket and still get rate-limited."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for _ in range(5):
            res = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "bad"},
            )
            assert res.status_code == 401

        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "bad"},
        )
        assert res.status_code == 429


# ============================================================================
# Phase 10C-4D.2: Atomic In-Flight Reservation Tests
# ============================================================================

def test_atomic_reservation_acquisition_and_in_flight_limit():
    """Verify max 2 concurrent in-flight reservations per IP."""
    limiter = LoginRateLimiter(max_concurrent=2)

    # First reservation: ALLOWED (in_flight becomes 1)
    res1 = limiter.acquire_reservation("192.168.1.100")
    assert res1 == ReservationResult.ALLOWED

    # Second reservation: ALLOWED (in_flight becomes 2)
    res2 = limiter.acquire_reservation("192.168.1.100")
    assert res2 == ReservationResult.ALLOWED

    # Third reservation: CONCURRENCY_EXCEEDED
    res3 = limiter.acquire_reservation("192.168.1.100")
    assert res3 == ReservationResult.CONCURRENCY_EXCEEDED

    # Release one: now another reservation can be acquired
    limiter.release_reservation("192.168.1.100")
    res4 = limiter.acquire_reservation("192.168.1.100")
    assert res4 == ReservationResult.ALLOWED

    # Clean up
    limiter.release_reservation("192.168.1.100")
    limiter.release_reservation("192.168.1.100")


@pytest.mark.anyio
async def test_reservation_released_after_successful_login(setup_users):
    """Reservation is released upon successful authentication."""
    transport = ASGITransport(app=app, client=("192.168.1.101", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "SuperSecret123!"},
        )
        assert res.status_code == 200

        # Verify in_flight is 0 and reservation slot is completely freed
        assert login_rate_limiter.acquire_reservation("192.168.1.101") == ReservationResult.ALLOWED
        login_rate_limiter.release_reservation("192.168.1.101")


@pytest.mark.anyio
async def test_reservation_released_after_wrong_password(setup_users):
    """Reservation is released upon password failure."""
    transport = ASGITransport(app=app, client=("192.168.1.102", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin_user", "password": "wrong_password"},
        )
        assert res.status_code == 401

        # Check in_flight count is 0 in the entry
        entry = login_rate_limiter._entries.get("192.168.1.102")
        assert entry is not None
        assert entry.in_flight == 0


@pytest.mark.anyio
async def test_reservation_released_after_unknown_username(setup_users):
    """Reservation is released upon non-existent user."""
    transport = ASGITransport(app=app, client=("192.168.1.103", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "ghost_admin", "password": "any_password"},
        )
        assert res.status_code == 401

        entry = login_rate_limiter._entries.get("192.168.1.103")
        assert entry is not None
        assert entry.in_flight == 0


@pytest.mark.anyio
async def test_reservation_released_after_inactive_account(setup_users):
    """Reservation is released upon inactive account."""
    transport = ASGITransport(app=app, client=("192.168.1.104", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/v1/auth/login",
            json={"username": "inactive_user", "password": "InactivePass123!"},
        )
        assert res.status_code == 401

        entry = login_rate_limiter._entries.get("192.168.1.104")
        assert entry is not None
        assert entry.in_flight == 0


@pytest.mark.anyio
async def test_reservation_released_after_unexpected_exception(setup_users):
    """Reservation is guaranteed released even if an unexpected exception occurs inside login()."""
    transport = ASGITransport(app=app, client=("192.168.1.105", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        with patch.object(Session, "query", side_effect=RuntimeError("Simulated DB crash")):
            try:
                res = await client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin_user", "password": "any"},
                )
                assert res.status_code == 500
            except RuntimeError:
                pass

        # In-flight count must be 0 despite unhandled error
        entry = login_rate_limiter._entries.get("192.168.1.105")
        if entry is not None:
            assert entry.in_flight == 0

        # Verify another reservation can be acquired (proving the slot was released)
        assert login_rate_limiter.acquire_reservation("192.168.1.105") == ReservationResult.ALLOWED
        login_rate_limiter.release_reservation("192.168.1.105")


# ============================================================================
# Phase 10C-4D.2: Safe Capacity Handling Tests
# ============================================================================

def test_full_capacity_rejects_new_ips_without_evicting_active_cooldown():
    """At max capacity, reject new IP with CAPACITY_EXHAUSTED without evicting active cooldown."""
    clock = FakeClock(1000.0)
    limiter = LoginRateLimiter(
        max_failures=2,
        window_seconds=100.0,
        cooldown_seconds=100.0,
        max_entries=2,
        time_func=clock,
    )

    # Fill IP 1 with 2 failures -> triggers cooldown until t=1100
    limiter.acquire_reservation("ip_1")
    limiter.record_failure("ip_1")
    limiter.release_reservation("ip_1")

    limiter.acquire_reservation("ip_1")
    limiter.record_failure("ip_1")
    limiter.release_reservation("ip_1")
    assert limiter.is_blocked("ip_1") is True

    # Fill IP 2 with 1 failure
    limiter.acquire_reservation("ip_2")
    limiter.record_failure("ip_2")
    limiter.release_reservation("ip_2")

    assert len(limiter._entries) == 2

    # Attempt new IP 3: Store is full and entries are active -> reject!
    res3 = limiter.acquire_reservation("ip_3")
    assert res3 == ReservationResult.CAPACITY_EXHAUSTED
    assert len(limiter._entries) == 2

    # Crucial guarantee: IP 1 cooldown must NOT have been evicted!
    assert limiter.is_blocked("ip_1") is True
    assert "ip_1" in limiter._entries


def test_full_capacity_does_not_evict_in_flight_entries():
    """Store at capacity must not evict entries with active in-flight reservations."""
    clock = FakeClock(1000.0)
    limiter = LoginRateLimiter(max_entries=2, time_func=clock)

    # IP 1 acquires reservation (in_flight = 1)
    assert limiter.acquire_reservation("ip_1") == ReservationResult.ALLOWED

    # IP 2 acquires reservation (in_flight = 1)
    assert limiter.acquire_reservation("ip_2") == ReservationResult.ALLOWED

    assert len(limiter._entries) == 2

    # IP 3 attempts reservation: capacity full, in-flight entries cannot be pruned
    assert limiter.acquire_reservation("ip_3") == ReservationResult.CAPACITY_EXHAUSTED
    assert "ip_1" in limiter._entries
    assert "ip_2" in limiter._entries

    limiter.release_reservation("ip_1")
    limiter.release_reservation("ip_2")


def test_expired_inactive_entries_pruned_to_make_room():
    """Expired inactive entries are cleanly pruned when capacity is reached."""
    clock = FakeClock(1000.0)
    limiter = LoginRateLimiter(
        max_failures=5,
        window_seconds=100.0,
        cooldown_seconds=100.0,
        max_entries=2,
        time_func=clock,
    )

    # Insert 2 failures on ip_1 and ip_2 at t=1000
    limiter.record_failure("ip_1")
    limiter.record_failure("ip_2")
    assert len(limiter._entries) == 2

    # Advance clock past 100s window so failures expire
    clock.advance(101.0)

    # Adding ip_3 should prune expired ip_1 and ip_2 and successfully allow ip_3
    assert limiter.acquire_reservation("ip_3") == ReservationResult.ALLOWED
    assert "ip_3" in limiter._entries
    limiter.release_reservation("ip_3")


def test_existing_ip_can_use_own_entry_at_capacity():
    """An IP that already has an entry in the store can authenticate even when store is full."""
    clock = FakeClock(1000.0)
    limiter = LoginRateLimiter(max_entries=2, max_failures=5, time_func=clock)

    # IP 1 has 1 failure
    limiter.record_failure("ip_1")
    # IP 2 has 1 failure
    limiter.record_failure("ip_2")
    assert len(limiter._entries) == 2

    # IP 1 attempts new reservation: should be ALLOWED because IP 1 already exists
    assert limiter.acquire_reservation("ip_1") == ReservationResult.ALLOWED

    # A completely new IP 3 is rejected
    assert limiter.acquire_reservation("ip_3") == ReservationResult.CAPACITY_EXHAUSTED

    limiter.release_reservation("ip_1")


# ============================================================================
# Concurrent Integration Test (Deterministic Barrier Coordination)
# ============================================================================

@pytest.mark.anyio
async def test_concurrent_http_requests_enforce_in_flight_reservation(setup_users):
    """
    Deterministic integration test verifying concurrent HTTP login requests respect
    the 2-request in-flight limit on the live FastAPI route.
    Uses threading Events to coordinate in-flight execution without sleep.
    """
    req1_entered = threading.Event()
    req2_entered = threading.Event()
    release_first_two = threading.Event()

    call_count = 0
    call_lock = threading.Lock()

    def coordinated_verify_password(password, hashed):
        nonlocal call_count
        with call_lock:
            call_count += 1
            current = call_count

        if current == 1:
            req1_entered.set()
            release_first_two.wait(timeout=10.0)
            return True
        elif current == 2:
            req2_entered.set()
            release_first_two.wait(timeout=10.0)
            return True
        return True

    transport = ASGITransport(app=app, client=("10.200.1.50", 12345))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        with patch("app.api.v1.auth.verify_password", side_effect=coordinated_verify_password):
            # Dispatch Request 1 and Request 2 concurrently in background tasks
            task1 = asyncio.create_task(
                client.post("/api/v1/auth/login", json={"username": "admin_user", "password": "SuperSecret123!"})
            )
            task2 = asyncio.create_task(
                client.post("/api/v1/auth/login", json={"username": "admin_user", "password": "SuperSecret123!"})
            )

            # Wait deterministically until both Request 1 and Request 2 hold reservations inside login()
            while not (req1_entered.is_set() and req2_entered.is_set()):
                await asyncio.sleep(0.001)

            # Now 2 requests are actively in-flight for IP 10.200.1.50.
            # Dispatch Request 3: It must be rejected IMMEDIATELY with HTTP 429
            res3 = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "SuperSecret123!"},
            )
            assert res3.status_code == 429
            assert res3.json()["detail"] == "Too many login attempts. Please try again later."

            # Unblock Request 1 and Request 2
            release_first_two.set()
            res1 = await task1
            res2 = await task2

            assert res1.status_code == 200
            assert res2.status_code == 200

            # After both finish, Request 4 can now be dispatched and succeed
            res4 = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin_user", "password": "SuperSecret123!"},
            )
            assert res4.status_code == 200


def test_rate_limiter_concurrency():
    """Verify thread-safe updates to the rate limiter under concurrent access."""
    clock = FakeClock(100.0)
    limiter = LoginRateLimiter(max_failures=10, window_seconds=60.0, cooldown_seconds=60.0, time_func=clock)

    def worker(worker_id: int):
        for _ in range(50):
            limiter.record_failure(f"192.168.1.{worker_id % 5}")
            limiter.is_blocked(f"192.168.1.{worker_id % 5}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    for i in range(5):
        assert limiter.is_blocked(f"192.168.1.{i}") is True
