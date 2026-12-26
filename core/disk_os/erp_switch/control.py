"""Single-row PostgreSQL writer interlock. Provision separately from release activation."""
from __future__ import annotations

from ..pg_recovery.logical import canonical
from ..pg_recovery.pg import Pg
from ..release_receiver.errors import Refused
from ..release_receiver.trust import whole

# Locking FOR SHARE (not KEY SHARE) keeps the grant pinned until the last
# business write commits. The coordinator's UPDATE drains such transactions.
INSTALL = """
CREATE TABLE public.bedrock_switch_control (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    writer_epoch bigint NOT NULL DEFAULT 0 CHECK (writer_epoch >= 0),
    writer text NOT NULL DEFAULT '',
    schema_version bigint NOT NULL CHECK (schema_version >= 0),
    jobs_enabled boolean NOT NULL DEFAULT false,
    effects_enabled boolean NOT NULL DEFAULT false,
    CHECK (writer <> '' OR NOT jobs_enabled),
    CHECK (NOT effects_enabled OR jobs_enabled)
);
REVOKE ALL ON public.bedrock_switch_control FROM PUBLIC;
CREATE FUNCTION public.bedrock_writer_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $gate$
DECLARE grant_row public.bedrock_switch_control;
BEGIN
    SELECT * INTO STRICT grant_row FROM public.bedrock_switch_control FOR SHARE;
    IF grant_row.writer = ''
       OR grant_row.writer_epoch::text IS DISTINCT FROM current_setting('bedrock.writer_epoch', true)
       OR grant_row.writer IS DISTINCT FROM current_setting('bedrock.release_id', true)
       OR (TG_ARGV[0] = 'jobs' AND NOT grant_row.jobs_enabled)
       OR (TG_ARGV[0] = 'effects' AND NOT grant_row.effects_enabled)
    THEN
        RAISE EXCEPTION 'writer fenced';
    END IF;
    RETURN NULL;
END
$gate$;
"""


def install(pg: Pg, schema_version: int):
    if not whole(schema_version):
        raise Refused("invalid_schema")
    pg.sql(INSTALL + f"INSERT INTO public.bedrock_switch_control(schema_version) VALUES ({schema_version})")


def closed(epoch: int, schema_version: int) -> dict:
    return dict(singleton=True, writer_epoch=epoch, schema_version=schema_version,
                writer="", jobs_enabled=False, effects_enabled=False)


def read(pg: Pg) -> dict:
    return pg.record("SELECT row_to_json(c) FROM public.bedrock_switch_control c WHERE singleton")


def replace(pg: Pg, primary: dict, old: dict, new: dict):
    """Compare and swap in one transaction on the identified primary."""
    if new["writer_epoch"] < old["writer_epoch"] or old["schema_version"] != new["schema_version"]:
        raise Refused("invalid_grant")

    def literal(data):
        return f"convert_from(decode('{canonical(data).hex()}', 'hex'), 'UTF8')::jsonb"

    count = pg.sql(f"""
        WITH target AS (
          SELECT * FROM jsonb_populate_record(NULL::public.bedrock_switch_control, {literal(new)})
        )
        UPDATE public.bedrock_switch_control AS c SET writer_epoch=t.writer_epoch, writer=t.writer,
               jobs_enabled=t.jobs_enabled, effects_enabled=t.effects_enabled
        FROM target t, pg_control_system(), pg_control_checkpoint()
        WHERE to_jsonb(c) = {literal(old)} AND NOT pg_is_in_recovery()
          AND jsonb_build_object('system_identifier', system_identifier::text, 'timeline', timeline_id,
                                 'database', current_database()) = {literal(primary)}
        RETURNING 1
    """)
    if count != "1":
        raise Refused("primary_or_grant_changed")
