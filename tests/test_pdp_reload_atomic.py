"""Verify publication, cancellation and tenant consistency."""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web

from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.pg import pgStorage
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.exceptions import ConfigError, PolicyReloadError

pytestmark = pytest.mark.asyncio
PACK = Path(__file__).resolve().parents[1] / "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml"


def _row(
    name: str,
    resource: str = "uri:/atomic",
    *,
    effect: str = "ALLOW",
    org_id: int = 1,
    client_id: int = 1,
) -> dict:
    """Return a complete classic storage row."""
    return {
        "name": name,
        "policy_type": "policy",
        "effect": effect,
        "resource": [resource],
        "actions": ["uri:read"],
        "groups": ["staff"],
        "org_id": org_id,
        "client_id": client_id,
    }


def _storage(rows: list[dict] | None = None) -> MagicMock:
    """Build an async storage double."""
    storage = MagicMock()
    storage.load_policies = AsyncMock(return_value=list(rows or []))
    storage.close = AsyncMock()
    return storage


async def _app(tmp_path: Path, storage: MagicMock) -> tuple[web.Application, PDP]:
    """Build an isolated app with the actual admin pack."""
    (tmp_path / PACK.name).write_bytes(PACK.read_bytes())

    @web.middleware
    async def session_middleware(request: web.Request, handler):
        request["authenticated"] = False
        return await handler(request)

    app = web.Application(middlewares=[session_middleware])
    pdp = PDP(storage=storage, yaml_storage=YAMLStorage(tmp_path))
    pdp.setup(app)
    return app, pdp


pytest_asyncio = pytest.importorskip("pytest_asyncio")
test_utils = pytest.importorskip("aiohttp.test_utils")


@pytest.fixture(autouse=True)
def _local_audit_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep AuditLog construction independent of sandbox DNS."""
    monkeypatch.setattr("socket.gethostbyname", lambda *_: "127.0.0.1")


@pytest_asyncio.fixture
async def aiohttp_client():
    """Provide real aiohttp clients without binding sandbox-forbidden sockets."""
    clients = []

    async def factory(app: web.Application):
        client = test_utils.TestClient(test_utils.TestServer(app))
        clients.append((client, app))
        for startup in app.on_startup:
            await startup(app)
        return client

    yield factory
    for client, app in clients:
        await client.session.close()
        for shutdown in app.on_shutdown:
            await shutdown(app)


def _names(pdp: PDP) -> list[str]:
    """Return the published policy names in index order."""
    return [policy.name for policy in pdp.evaluator._index.all()]


def _snapshot(pdp: PDP) -> tuple:
    """Capture all publication state that a failed reload must preserve."""
    return (
        pdp.evaluator._index,
        pdp.evaluator._policies_json,
        tuple(id(policy) for policy in pdp.policies()),
        pdp._generation,
        dict(pdp._tenant_evaluators),
    )


async def _started(aiohttp_client, tmp_path: Path, storage: MagicMock) -> tuple[PDP, object]:
    """Start the real router and return its PDP and client."""
    app, pdp = await _app(tmp_path, storage)
    client = await aiohttp_client(app)
    assert app["abac"] is pdp
    assert app["policy_evaluator"] is pdp.evaluator
    return pdp, client


async def test_db_failure_keeps_previous_index(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Db failure keeps previous index."""
    storage = _storage([_row("db_before")])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    before = _snapshot(pdp)
    assert "db_before" in _names(pdp)
    storage.load_policies.side_effect = RuntimeError("database unavailable")

    with pytest.raises(PolicyReloadError, match="DB storage: database unavailable") as error:
        await pdp.reload_policies()

    assert error.value.status == 503
    assert _snapshot(pdp) == before
    assert "db_before" in _names(pdp)


async def test_broken_yaml_keeps_previous_index(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Broken yaml keeps previous index."""
    pdp, _ = await _started(aiohttp_client, tmp_path, _storage())
    policy_path = tmp_path / PACK.name
    cached = list(pdp.yaml_storage._policies)
    before = _snapshot(pdp)

    for document in ("policies: [", "policies:\n  - effect: allow\n"):
        policy_path.write_text(document)
        with pytest.raises(PolicyReloadError, match="YAML storage") as error:
            await pdp.reload_policies()
        assert PACK.name in str(error.value)
        assert pdp.yaml_storage._policies == cached
        assert _snapshot(pdp) == before


async def test_yaml_directory_removed_after_load(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Yaml directory removed after load."""
    pdp, _ = await _started(aiohttp_client, tmp_path, _storage())
    before = _snapshot(pdp)
    (tmp_path / PACK.name).unlink()
    tmp_path.rmdir()

    with pytest.raises(PolicyReloadError, match="does not exist"):
        await pdp.reload_policies()
    assert _snapshot(pdp) == before

    never_existed = tmp_path.parent / f"{tmp_path.name}-never-existed"
    clean = PDP(storage=_storage(), yaml_storage=YAMLStorage(never_existed))
    assert await clean.reload_policies() == 0


async def test_strict_yaml_document(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Strict yaml document."""
    pdp, _ = await _started(aiohttp_client, tmp_path, _storage())
    policy_path = tmp_path / PACK.name
    before = _snapshot(pdp)
    cached = list(pdp.yaml_storage._policies)
    invalid_documents = (
        "",
        "# only a comment\n",
        "null\n",
        "- not-a-mapping\n",
        "version: '1.0'\n",
        "polices: []\n",
        "policies: wrong\n",
        "policies: [scalar]\n",
    )

    for document in invalid_documents:
        policy_path.write_text(document)
        with pytest.raises(PolicyReloadError) as error:
            await pdp.reload_policies()
        assert error.value.status == 503
        assert PACK.name in str(error.value)
        assert pdp.yaml_storage._policies == cached
        assert _snapshot(pdp) == before

    policy_path.write_text("policies: []\n")
    assert await pdp.reload_policies() == 0
    assert pdp.yaml_storage._policies == []
    assert _names(pdp) == []


async def test_startup_publishes_tolerant_snapshot(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Startup publishes tolerant snapshot."""
    (tmp_path / "broken.yaml").write_text("policies: [")
    storage = _storage()
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    assert "abac_policies_admin_access" in _names(pdp)
    assert pdp._published

    cold = await pdp._get_tenant_evaluator(8, 9)
    assert "abac_policies_admin_access" in [policy.name for policy in cold._index.all()]
    storage.load_policies.reset_mock()
    preloaded = PDP(storage=storage, evaluator=pdp.evaluator)
    preloaded_app = web.Application()
    preloaded.setup(preloaded_app)
    await aiohttp_client(preloaded_app)
    storage.load_policies.assert_not_awaited()
    tenant = await preloaded._get_tenant_evaluator(8, 9)
    assert "abac_policies_admin_access" in [policy.name for policy in tenant._index.all()]


async def test_cold_tenant_after_failed_reload(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Cold tenant after failed reload."""
    rows = [
        _row("global"),
        _row("org_only", org_id=7),
        _row("client_only", client_id=9),
        _row("duplicate"),
        _row("duplicate", org_id=7, client_id=9),
        _row("with_negation", resource="!uri:/blocked", org_id=7, client_id=9),
    ]
    storage = _storage(rows)
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    warm = await pdp._get_tenant_evaluator(7, 9)
    warm_names = [policy.name for policy in warm._index.all()]
    assert {"global", "org_only", "client_only", "duplicate", "with_negation_negated"} <= set(warm_names)

    storage.load_policies.return_value = [_row("changed", org_id=7, client_id=9)]
    (tmp_path / PACK.name).write_text("policies: [")
    with pytest.raises(PolicyReloadError):
        await pdp.reload_policies()
    storage.load_policies.reset_mock()
    pdp._tenant_evaluators.clear()
    cold = await pdp._get_tenant_evaluator(7, 9)
    assert [policy.name for policy in cold._index.all()] == warm_names
    storage.load_policies.assert_not_awaited()

    (tmp_path / PACK.name).write_bytes(PACK.read_bytes())
    storage.load_policies.side_effect = RuntimeError("db failed")
    with pytest.raises(PolicyReloadError):
        await pdp.reload_policies()
    storage.load_policies.reset_mock()
    pdp._tenant_evaluators.clear()
    other_axis = await pdp._get_tenant_evaluator(8, 9)
    other_names = [policy.name for policy in other_axis._index.all()]
    assert "global" in other_names and "client_only" in other_names
    assert "org_only" not in other_names and "changed" not in other_names
    storage.load_policies.assert_not_awaited()


async def test_tenant_build_crosses_publication(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tenant build crosses publication."""
    storage = _storage([_row("old", org_id=7, client_id=9)])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    pdp._tenant_evaluators.clear()
    original = pdp._build_tenant_evaluator
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def blocked_build(org_id: int, client_id: int):
        nonlocal calls
        calls += 1
        result = await original(org_id, client_id)
        if calls == 1:
            entered.set()
            await release.wait()
        return result

    monkeypatch.setattr(pdp, "_build_tenant_evaluator", blocked_build)
    pending = asyncio.create_task(pdp._get_tenant_evaluator(7, 9))
    await asyncio.wait_for(entered.wait(), timeout=1)
    storage.load_policies.return_value = [_row("new", org_id=7, client_id=9)]
    await pdp.reload_policies()
    release.set()
    evaluator = await asyncio.wait_for(pending, timeout=1)
    assert calls == 2
    assert "new" in [policy.name for policy in evaluator._index.all()]
    assert evaluator is pdp._tenant_evaluators[(7, 9)]


async def test_tenant_build_retries_stale_failure_and_success(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Discard crossed failures and results before caching the committed snapshot."""
    storage = _storage([_row("old", org_id=7, client_id=9)])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    pdp._tenant_evaluators.clear()
    original = pdp._build_tenant_evaluator
    calls = 0

    async def crossed_build(org_id: int, client_id: int):
        nonlocal calls
        calls += 1
        result = await original(org_id, client_id)
        if calls < 3:
            storage.load_policies.return_value = [_row(f"generation_{calls}", org_id=7, client_id=9)]
            await pdp.reload_policies()
            if calls == 1:
                raise RuntimeError("stale failure")
        return result

    monkeypatch.setattr(pdp, "_build_tenant_evaluator", crossed_build)
    evaluator = await asyncio.wait_for(pdp._get_tenant_evaluator(7, 9), timeout=1)
    assert calls == 3
    assert "generation_2" in [policy.name for policy in evaluator._index.all()]
    assert evaluator is pdp._tenant_evaluators[(7, 9)]


async def test_tenant_build_exhaustion_denies_strict_callers(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Churn exhausts three builds and strict calls reject the shared fallback."""
    storage = _storage([_row("old", org_id=7, client_id=9)])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    pdp._tenant_evaluators.clear()
    original = pdp._build_tenant_evaluator
    calls = 0

    async def crossed_build(org_id: int, client_id: int):
        nonlocal calls
        calls += 1
        result = await original(org_id, client_id)
        await pdp.reload_policies()
        return result

    logger = MagicMock()
    monkeypatch.setattr(pdp, "logger", logger)
    monkeypatch.setattr(pdp, "_build_tenant_evaluator", crossed_build)
    evaluator = await asyncio.wait_for(pdp._get_tenant_evaluator(7, 9), timeout=1)
    assert evaluator is pdp.evaluator
    assert calls == 3
    assert (7, 9) not in pdp._tenant_evaluators
    logger.warning.assert_called_with("Tenant build superseded for (%s, %s)", 7, 9)

    monkeypatch.setattr("navigator_auth.abac.pdp.ABAC_TENANT_SQL_FILTERING", True)
    ctx = MagicMock(org_id=7, client_id=9)
    with pytest.raises(web.HTTPForbidden):
        await asyncio.wait_for(
            pdp.evaluate_resource(None, ctx, "uri", "/atomic", "uri:read", require_tenant_evaluator=True),
            timeout=1,
        )
    assert calls == 6
    assert (7, 9) not in pdp._tenant_evaluators


async def test_tenant_build_failure_warns_with_tenant(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ordinary build failure returns shared state without caching it."""
    pdp, _ = await _started(aiohttp_client, tmp_path, _storage())
    failure = RuntimeError("build failed")
    build = AsyncMock(side_effect=failure)
    logger = MagicMock()
    monkeypatch.setattr(pdp, "_build_tenant_evaluator", build)
    monkeypatch.setattr(pdp, "logger", logger)

    assert await pdp._get_tenant_evaluator(7, 9) is pdp.evaluator
    build.assert_awaited_once_with(7, 9)
    assert (7, 9) not in pdp._tenant_evaluators
    logger.warning.assert_called_once_with("Tenant build failed for (%s, %s): %s", 7, 9, failure)


@pytest.mark.parametrize("failure", ["adapt", "finalize", "serialize"])
async def test_index_build_failure_keeps_generation(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """Index build failure keeps generation."""
    storage = _storage([_row("before")])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    tenant = await pdp._get_tenant_evaluator(7, 9)
    before = _snapshot(pdp)
    storage.load_policies.return_value = [_row("after")]

    if failure == "adapt":
        class_name, attribute = "PolicyAdapter", "adapt_batch"
    elif failure == "finalize":
        class_name, attribute = "PolicyIndex", "finalize"

    if failure == "serialize":
        original = pdp.evaluator._serialize_policies_from_index
        monkeypatch.setattr(
            pdp.evaluator,
            "_serialize_policies_from_index",
            MagicMock(side_effect=RuntimeError(failure)),
        )
    else:
        module = pytest.importorskip("navigator_auth.abac.pdp")
        owner = getattr(module, class_name)
        original = getattr(owner, attribute)
        monkeypatch.setattr(owner, attribute, MagicMock(side_effect=RuntimeError(failure)))

    with pytest.raises(PolicyReloadError, match="policy index"):
        await pdp.reload_policies()
    assert _snapshot(pdp) == before
    assert pdp._tenant_evaluators[(7, 9)] is tenant

    if failure == "serialize":
        monkeypatch.setattr(pdp.evaluator, "_serialize_policies_from_index", original)
    else:
        monkeypatch.setattr(owner, attribute, original)
    assert await pdp.reload_policies() > 0
    assert "after" in _names(pdp)


class _Connection:
    """Async connection context returning a chosen query pair."""

    def __init__(self, result, error):
        self.query = AsyncMock(return_value=(result, error))

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False


@pytest.mark.parametrize("tenant", [None, (7, 9)])
@pytest.mark.parametrize("result,error", [(None, None), ([], "boom"), ([_row("row")], "boom")])
async def test_pg_null_is_not_empty(
    aiohttp_client,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tenant,
    result,
    error,
) -> None:
    """Pg null is not empty."""
    storage = object.__new__(pgStorage)
    connection = _Connection(result, error)
    monkeypatch.setattr(storage, "connection", lambda: connection)
    args = tenant or ()
    with pytest.raises(ConfigError):
        await storage.load_policies(*args)

    pdp, _ = await _started(aiohttp_client, tmp_path, _storage([_row("prior")]))
    prior = _snapshot(pdp)
    pdp.storage = storage
    with pytest.raises(PolicyReloadError, match="DB storage"):
        await pdp.reload_policies()
    assert _snapshot(pdp) == prior
    assert "prior" in _names(pdp)


async def test_reload_cancellation(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reload cancellation."""
    storage = _storage([_row("prior")])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    before = _snapshot(pdp)
    status = pdp.reload_status

    await pdp._reload_lock.acquire()
    queued = asyncio.create_task(pdp.reload_policies())
    await asyncio.sleep(0)
    queued.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued
    pdp._reload_lock.release()
    assert pdp.reload_status == status

    entered = asyncio.Event()
    release = asyncio.Event()

    async def stubborn_fetch():
        entered.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            return None

    storage.load_policies.side_effect = stubborn_fetch
    reading = asyncio.create_task(pdp.reload_policies())
    await asyncio.wait_for(entered.wait(), timeout=1)
    reading.cancel()
    with pytest.raises(asyncio.CancelledError):
        await reading
    assert pdp.reload_status == status
    assert _snapshot(pdp) == before
    assert not [task for task in asyncio.all_tasks() if task is not asyncio.current_task() and not task.done()]

    storage.load_policies.side_effect = None
    storage.load_policies.return_value = [_row("after")]
    assert await asyncio.wait_for(pdp.reload_policies(), timeout=1) > 0


@pytest.mark.parametrize("exceptional", [False, True])
async def test_reload_reader_cleanup_failure(aiohttp_client, tmp_path: Path, exceptional: bool) -> None:
    """Drain failed readers without suppressing process-level exceptions."""
    class ReaderExit(BaseException):
        """Distinguish cleanup failure from ordinary source errors."""

    storage = _storage([_row("prior")])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    before = _snapshot(pdp)
    status = pdp.reload_status
    entered = asyncio.Event()
    drained = asyncio.Event()
    failure = ReaderExit("cleanup") if exceptional else RuntimeError("cleanup")

    async def failing_fetch():
        entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            raise failure
        finally:
            drained.set()

    storage.load_policies.side_effect = failing_fetch
    reading = asyncio.create_task(pdp.reload_policies())
    await asyncio.wait_for(entered.wait(), timeout=1)
    reading.cancel()
    with pytest.raises(ReaderExit if exceptional else asyncio.CancelledError) as error:
        await reading
    if exceptional:
        assert error.value is failure
    assert drained.is_set()
    assert pdp.reload_status == status
    assert _snapshot(pdp) == before
    assert not pdp._reload_lock.locked()

    storage.load_policies.side_effect = None
    storage.load_policies.return_value = [_row("after")]
    assert await asyncio.wait_for(pdp.reload_policies(), timeout=1) > 0
    assert "after" in _names(pdp)


@pytest.mark.parametrize("result,error", [([], None), (None, "Data was not found")])
async def test_empty_table_is_success(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, result, error
) -> None:
    """Empty table is success."""
    storage = object.__new__(pgStorage)
    connection = _Connection(result, error)
    monkeypatch.setattr(storage, "connection", lambda: connection)
    assert await storage.load_policies() == []
    assert await storage.load_policies(7, 9) == []

    pdp, _ = await _started(aiohttp_client, tmp_path, _storage([]))
    yaml_names = set(_names(pdp))
    assert await pdp.reload_policies() == len(yaml_names)
    assert set(_names(pdp)) == yaml_names


async def test_success_after_failure_clears_error(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Success after failure clears error."""
    storage = _storage([_row("prior")])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    storage.load_policies.side_effect = RuntimeError("failed")
    with pytest.raises(PolicyReloadError):
        await pdp.reload_policies()
    failed = pdp.reload_status
    assert failed.last_error and failed.last_success_at is None

    storage.load_policies.side_effect = None
    storage.load_policies.return_value = [_row("after")]
    await pdp.reload_policies()
    succeeded = pdp.reload_status
    assert succeeded.last_error is None
    assert succeeded.last_success_at is not None
    assert succeeded.last_attempt_at >= failed.last_attempt_at


async def test_startup_failure_is_recorded(aiohttp_client, tmp_path: Path) -> None:
    """A source that fails at startup shows in reload_status until a reload succeeds."""
    storage = _storage()
    storage.load_policies.side_effect = RuntimeError("database unavailable")
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    status = pdp.reload_status
    assert status.last_error == "DB storage: database unavailable"
    assert status.last_attempt_at is not None and status.last_success_at is None
    assert "abac_policies_admin_access" in _names(pdp)  # the YAML source still loaded

    storage.load_policies.side_effect = None
    storage.load_policies.return_value = [_row("after")]
    await pdp.reload_policies()
    assert pdp.reload_status.last_error is None
    assert pdp.reload_status.last_success_at is not None


async def test_startup_records_every_failed_source(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both sources failing at startup are reported together."""
    storage = _storage()
    storage.load_policies.side_effect = RuntimeError("db down")
    monkeypatch.setattr(YAMLStorage, "load_policies", AsyncMock(side_effect=OSError("unreadable")))
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    assert pdp.reload_status.last_error == "DB storage: db down; YAML storage: unreadable"


async def test_clean_startup_records_no_error(aiohttp_client, tmp_path: Path) -> None:
    """A startup whose sources all load leaves no error."""
    pdp, _ = await _started(aiohttp_client, tmp_path, _storage([_row("prior")]))
    assert pdp.reload_status.last_error is None


async def test_concurrent_reloads_serialize(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Concurrent reloads serialize."""
    storage = _storage([_row("initial")])
    pdp, _ = await _started(aiohttp_client, tmp_path, storage)
    first_entered = asyncio.Event()
    first_release = asyncio.Event()
    reads = 0
    index_after_first = None

    async def blocking_fetch():
        nonlocal reads, index_after_first
        reads += 1
        if reads == 1:
            first_entered.set()
            await first_release.wait()
            return [_row("first")]
        index_after_first = pdp.evaluator._index
        return [_row("second")]

    storage.load_policies.side_effect = blocking_fetch
    first = asyncio.create_task(pdp.reload_policies())
    await asyncio.wait_for(first_entered.wait(), timeout=1)
    second = asyncio.create_task(pdp.reload_policies())
    await asyncio.sleep(0)
    assert reads == 1
    first_release.set()
    await asyncio.gather(first, second)
    assert reads == 2
    assert index_after_first is not None
    assert "first" in [policy.name for policy in index_after_first.all()]
    assert "second" in _names(pdp)
