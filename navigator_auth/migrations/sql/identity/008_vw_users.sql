-- auth.vw_users: the user view read by the login (AUTH_USERS_VIEW), plus the
-- auth.user_attributes table that feeds its employee columns.
--
-- The view used to exist only as hand-applied SQL, so databases drifted: one
-- without `organizations` rejects every login with
--
--     column "organizations" does not exist
--
-- An EXISTING view is never replaced. Deployments extend it with their own
-- sources, and overwriting it would silently drop them. When the existing view
-- has no `organizations` column the postcondition in checks.py keeps this file
-- pending, so the gap is reported instead of being recorded as done.
--
-- No-op when the platform tables the view reads are absent.
DO $$
BEGIN
    IF to_regclass('auth.users') IS NULL
       OR to_regclass('auth.groups') IS NULL
       OR to_regclass('auth.user_groups') IS NULL
       OR to_regclass('auth.programs') IS NULL
       OR to_regclass('auth.program_groups') IS NULL
       OR to_regclass('auth.organizations') IS NULL
       OR to_regclass('auth.organization_users') IS NULL
    THEN
        RAISE NOTICE 'auth.vw_users: platform tables are missing, nothing to do.';
        RETURN;
    END IF;

    CREATE TABLE IF NOT EXISTS auth.user_attributes (
        user_id         BIGINT PRIMARY KEY
                        REFERENCES auth.users (user_id)
                        ON UPDATE CASCADE ON DELETE CASCADE
                        DEFERRABLE INITIALLY DEFERRED,
        department_code VARCHAR,
        position_id     VARCHAR,
        associate_id    VARCHAR,
        associate_oid   VARCHAR,
        attributes      JSONB,
        created_at      TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        location_code   VARCHAR,
        job_code        VARCHAR(80),
        worker_type     VARCHAR(20),
        birthday        VARCHAR(20),
        start_date      TIMESTAMPTZ
    );

    IF to_regclass('auth.vw_users') IS NOT NULL THEN
        RAISE NOTICE 'auth.vw_users already exists and is left unchanged.';
        RETURN;
    END IF;

    -- reports_to_associate_oid / manager_id have no source in the base schema;
    -- they are declared so a deployment can fill them with CREATE OR REPLACE.
    CREATE VIEW auth.vw_users AS
    SELECT u.user_id, u.password, u.last_login, u.is_superuser, u.username,
           u.first_name, u.last_name, u.display_name, u.email, u.is_staff,
           u.alt_email, ut.associate_id, ut.associate_oid, ut.department_code,
           ut.job_code, ut.position_id, u.title, u.avatar, u.is_active,
           u.is_new, u.created_at, g.group_id, g.groups, p.program_id,
           p.programs, ut.birthday, ut.start_date, ut.worker_type,
           NULL::varchar(16) AS reports_to_associate_oid,
           NULL::varchar(75) AS manager_id,
           COALESCE(o.organizations, '[]'::jsonb) AS organizations
      FROM auth.users u
      LEFT JOIN auth.user_attributes ut ON ut.user_id = u.user_id
      LEFT JOIN LATERAL (
            SELECT array_agg(ug.group_id)   AS group_id,
                   array_agg(ag.group_name) AS groups
              FROM auth.user_groups ug
              JOIN auth.groups ag ON ag.group_id = ug.group_id
             WHERE ug.user_id = u.user_id AND ag.is_active
      ) g ON true
      LEFT JOIN LATERAL (
            SELECT array_agg(pr.program_id)   AS program_id,
                   array_agg(pr.program_slug) AS programs
              FROM auth.program_groups pg
              JOIN auth.programs pr ON pr.program_id = pg.program_id
             WHERE pg.group_id = ANY (g.group_id) AND pr.is_active
      ) p ON true
      LEFT JOIN LATERAL (
            SELECT jsonb_agg(to_jsonb(ou.*) || jsonb_build_object('name', org.organization)) AS organizations
              FROM auth.organization_users ou
              JOIN auth.organizations org ON org.org_id = ou.org_id
             WHERE ou.user_id = u.user_id
      ) o ON true;
END $$;
