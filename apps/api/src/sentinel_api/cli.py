"""`sentinel-api` command line: database migrations, admin bootstrap, legacy import, OpenAPI export."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from sqlalchemy import select

from sentinel_api.core import security
from sentinel_api.core.clock import clock
from sentinel_api.core.config import API_ROOT, Settings, load_settings
from sentinel_api.core.errors import AppError
from sentinel_api.db import migrate
from sentinel_api.db.session import create_engine, create_sessionmaker
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.user import Role, User
from sentinel_api.services import audit_service, user_service
from sentinel_api.services.context import CLI_CONTEXT
from sentinel_api.services.legacy_import import import_legacy

app = typer.Typer(no_args_is_help=True, add_completion=False, help="SentinelProxy API administration")
db_app = typer.Typer(no_args_is_help=True, help="Database commands")
app.add_typer(db_app, name="db")


def _settings() -> Settings:
    try:
        return load_settings()
    except ValidationError as exc:
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", ())) or "settings"
            typer.secho(f"Config error ({loc}): {err.get('msg')}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc


def _db_path_for_display(settings: Settings) -> str:
    return settings.resolved_database_url.split("///", 1)[-1]


@db_app.command("upgrade")
def db_upgrade() -> None:
    """Apply all migrations (alembic upgrade head)."""
    settings = _settings()
    migrate.upgrade(settings.resolved_database_url)
    typer.echo(f"Database at {_db_path_for_display(settings)} is at revision {migrate.current_head()}")


@app.command("create-admin")
def create_admin(
    username: Annotated[str | None, typer.Option(help="Admin username (prompted if omitted)")] = None,
    update: Annotated[
        bool, typer.Option("--update", help="If the user exists, reset its password and make it admin")
    ] = False,
) -> None:
    """Create an admin interactively (hidden password with confirmation; policy enforced)."""
    settings = _settings()
    name = username or typer.prompt("Admin username")
    try:
        security.validate_username(name)
    except security.PolicyError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc

    for _attempt in range(3):
        password = typer.prompt("Password", hide_input=True, confirmation_prompt=True)
        try:
            security.validate_password(password, username=name)
            break
        except security.PolicyError as exc:
            typer.secho(str(exc), fg=typer.colors.RED, err=True)
    else:
        raise typer.Exit(1)

    async def run() -> str:
        engine = create_engine(settings.resolved_database_url)
        try:
            async with create_sessionmaker(engine)() as db:
                existing = await db.scalar(select(User).where(User.username == name))
                if existing is None:
                    await user_service.create_user(
                        db, actor=None, username=name, password=password, role=Role.ADMIN, ctx=CLI_CONTEXT
                    )
                    return "created"
                if not update:
                    raise AppError(
                        409, "username_taken", f"User '{name}' already exists (use --update to reset it)"
                    )
                existing.password_hash = security.hash_password(password)
                existing.password_changed_at = clock.now()
                existing.role = Role.ADMIN
                existing.disabled = False
                from sentinel_api.services.auth_service import revoke_user_sessions

                await revoke_user_sessions(db, existing.id, reason="cli_admin_reset")
                audit_service.record(
                    db,
                    action="user.admin_reset",
                    result=AuditResult.SUCCESS,
                    actor=None,
                    ctx=CLI_CONTEXT,
                    target_type="user",
                    target_id=existing.id,
                )
                await db.commit()
                return "updated"
        finally:
            await engine.dispose()

    try:
        outcome = asyncio.run(run())
    except AppError as exc:
        typer.secho(exc.message, fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"Admin '{name}' {outcome}.")


@app.command("import-legacy")
def import_legacy_cmd(
    data_dir: Annotated[
        Path, typer.Option("--data-dir", help="Folder with the v1 engine's users.db (opened read-only)")
    ],
) -> None:
    """Import users (bcrypt hashes kept, rehashed to Argon2id on login) and the MAC allowlist from v1."""
    settings = _settings()
    folder = data_dir if data_dir.is_absolute() else (Path.cwd() / data_dir)

    async def run() -> None:
        engine = create_engine(settings.resolved_database_url)
        try:
            async with create_sessionmaker(engine)() as db:
                report = await import_legacy(
                    db, folder.resolve(), report_dir=settings.data_dir / "import-reports"
                )
        finally:
            await engine.dispose()
        typer.echo(f"Legacy users found:              {report.users_found}")
        typer.echo(f"Users imported:                  {report.users_imported}")
        typer.echo(f"Users already present (skipped): {report.users_already_present}")
        typer.echo(f"Users without usable password:   {report.users_without_usable_password} (must be reset)")
        for mapping, count in sorted(report.roles_mapped.items()):
            typer.echo(f"Role mapped {mapping}: {count}")
        typer.echo(f"MAC entries found:               {report.macs_found}")
        typer.echo(f"MAC entries imported:            {report.macs_imported}")
        typer.echo(f"MAC entries already present:     {report.macs_already_present}")
        for reason in report.skipped:
            typer.echo(f"Skipped: {reason}")
        cfg = report.config
        if cfg is not None:
            typer.echo("--- configuration")
            typer.echo(f"DNS settings:                    {cfg.dns_settings}")
            typer.echo(f"SafeSearch:                      {cfg.safesearch}")
            typer.echo(f"Adaptive settings:               {cfg.adaptive_settings}")
            typer.echo(f"DNS upstreams imported/present:  {cfg.upstreams_imported}/{cfg.upstreams_present}")
            typer.echo(f"Profiles created/updated:        {cfg.profiles_created}/{cfg.profiles_updated}")
            typer.echo(
                f"Device assignments imp/present:  {cfg.assignments_imported}/{cfg.assignments_present}"
            )
            typer.echo(
                f"Adaptive suggestions imported:   {cfg.suggestions_imported}"
                f" (+{cfg.ignored_imported} ignored)"
            )
            typer.echo(f"Adaptive suggestions present:    {cfg.suggestions_present}")
            typer.echo(f"Blocklist rows read:             {cfg.blocklist_rows}")
            typer.echo(f"Blocklist entries imported:      {cfg.blocklist_imported}")
            typer.echo(f"Blocklist entries present:       {cfg.blocklist_present}")
            typer.echo(f"Blocklist invalid (skipped):     {cfg.blocklist_invalid}")
            typer.echo(f"Blocklist sources created:       {cfg.sources_created}")
            for note in cfg.notes:
                typer.echo(f"Note: {note}")
            if cfg.skipped:
                typer.echo(f"Config items skipped:            {len(cfg.skipped)}")
        if report.skipped_report is not None:
            typer.echo(f"Skipped-items report: {report.skipped_report}")

    try:
        asyncio.run(run())
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc


@app.command("fake-engine")
def fake_engine(
    url: Annotated[str | None, typer.Option(help="API base URL (default: 127.0.0.1 + the api port)")] = None,
    rate: Annotated[float, typer.Option(help="Events per second")] = 20.0,
    duration: Annotated[float | None, typer.Option(help="Seconds to run (default: until Ctrl+C)")] = None,
    seed: Annotated[int | None, typer.Option(help="Random seed for reproducible data")] = None,
    backfill_hours: Annotated[
        float, typer.Option(help="First send this many hours of history (spread timestamps)", min=0, max=720)
    ] = 0,
    i_know_this_is_real: Annotated[
        bool, typer.Option("--i-know-this-is-real", help="Allow a DATA_DIR that is not a folder named 'demo'")
    ] = False,
) -> None:
    """Dev/demo data source speaking the engine contract (never touches the host).

    Refuses to run unless DATA_DIR is a folder named `demo` (see `pnpm demo`)."""
    from sentinel_api.devtools.fake_engine import demo_guard_error, run_fake_engine

    settings = _settings()
    if error := demo_guard_error(settings, force=i_know_this_is_real):
        typer.secho(error, fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    if settings.engine_api_token is None:
        typer.secho(
            "ENGINE_API_TOKEN is not set in .env (run `pnpm secrets:generate`)", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(2)
    asyncio.run(
        run_fake_engine(
            url or f"http://127.0.0.1:{settings.api_port}",
            settings.engine_api_token.get_secret_value(),
            rate=rate,
            duration=duration,
            seed=seed,
            backfill_hours=backfill_hours,
        )
    )


@app.command("demo-users")
def demo_users(
    credentials_file: Annotated[
        Path | None,
        typer.Option(help="Where to keep the generated passwords (default: DATA_DIR/credentials.txt)"),
    ] = None,
) -> None:
    """Create the demo accounts (demo-admin, demo-viewer). Only when DATA_DIR is a folder named 'demo'."""
    from sentinel_api.devtools.demo import ensure_demo_ca, ensure_demo_users

    settings = _settings()
    try:
        result = asyncio.run(ensure_demo_users(settings, credentials_file))
        if ensure_demo_ca(settings):
            typer.echo("Created a demo root CA certificate (no private key kept; demo only)")
    except RuntimeError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc
    path = credentials_file or settings.data_dir / "credentials.txt"
    if result.generated:
        typer.secho("Demo accounts (shown once; also saved to the credentials file):", fg=typer.colors.GREEN)
        for name, password in result.credentials.items():
            typer.echo(f"  {name}: {password}")
    else:
        typer.echo(f"Demo accounts ready (passwords in {path})")
    if result.created or result.reset:
        typer.echo(f"  created: {', '.join(result.created) or '-'}; reset: {', '.join(result.reset) or '-'}")


@app.command("serve")
def serve(
    host: Annotated[str | None, typer.Option(help="Bind address (default API_HOST, 127.0.0.1)")] = None,
    port: Annotated[int | None, typer.Option(help="Port (default API_PORT, from shared/ports.json)")] = None,
    reload: Annotated[bool, typer.Option(help="Restart on code changes (development)")] = False,
) -> None:
    """Run the API with uvicorn on API_HOST:API_PORT (127.0.0.1 and the `api` port by default)."""
    import uvicorn

    settings = _settings()
    uvicorn.run(
        "sentinel_api.main:create_app",
        factory=True,
        host=host or settings.api_host,
        port=port or settings.api_port,
        reload=reload,
    )


@app.command("export-openapi")
def export_openapi(
    output: Annotated[Path, typer.Option(help="Output file")] = API_ROOT / "openapi.json",
) -> None:
    """Write the OpenAPI schema (used to generate the web client)."""
    from sentinel_api.main import create_app

    app_ = create_app(_settings())
    spec = app_.openapi()
    # Always LF so the committed schema is byte-identical on every OS.
    output.write_bytes((json.dumps(spec, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    typer.echo(f"Wrote {output} ({len(spec.get('paths', {}))} paths)")


if __name__ == "__main__":  # pragma: no cover
    app()
