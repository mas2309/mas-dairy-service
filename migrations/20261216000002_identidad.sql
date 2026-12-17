-- =============================================================================
-- Tenants, usuarios, dispositivos y sesiones, todos protegidos con RLS.
-- =============================================================================

CREATE TABLE lacteos.tenant (
    id          uuid PRIMARY KEY,
    nombre      varchar(150) NOT NULL,
    nit         varchar(20)  NOT NULL,
    activo      boolean      NOT NULL DEFAULT true,
    creado_en   timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT tenant_nit_unico UNIQUE (nit)
);

CREATE TABLE lacteos.usuario (
    id                  uuid PRIMARY KEY,
    tenant_id           uuid         NOT NULL REFERENCES lacteos.tenant (id),
    email               varchar(254) NOT NULL,
    nombre              varchar(120) NOT NULL,
    telefono            varchar(20),
    rol                 varchar(20)  NOT NULL
        CHECK (rol IN ('superadmin', 'admin_cliente', 'operador', 'recolector')),
    hash_contrasena     text         NOT NULL,
    activo              boolean      NOT NULL DEFAULT true,
    intentos_fallidos   integer      NOT NULL DEFAULT 0 CHECK (intentos_fallidos >= 0),
    bloqueado_hasta     timestamptz,
    creado_en           timestamptz  NOT NULL DEFAULT now(),
    -- El correo es único en toda la plataforma: el login solo pide correo y contraseña.
    CONSTRAINT usuario_email_unico UNIQUE (email),
    CONSTRAINT usuario_email_minusculas CHECK (email = lower(email)),
    -- Permite claves foráneas compuestas (tenant_id, id) desde otras tablas.
    CONSTRAINT usuario_tenant_id_unico UNIQUE (tenant_id, id)
);
CREATE INDEX usuario_tenant_idx ON lacteos.usuario (tenant_id);

CREATE TABLE lacteos.dispositivo (
    id                      uuid PRIMARY KEY,
    tenant_id               uuid         NOT NULL,
    usuario_id              uuid         NOT NULL,
    -- Identificador de instalación que genera la app (no es el IMEI ni datos del equipo).
    identificador           varchar(128) NOT NULL,
    nombre                  varchar(120),
    plataforma              varchar(20)  NOT NULL CHECK (plataforma IN ('android')),
    registrado_en           timestamptz  NOT NULL DEFAULT now(),
    ultimo_uso_en           timestamptz  NOT NULL DEFAULT now(),
    revocado_en             timestamptz,
    revocado_por            uuid,
    CONSTRAINT dispositivo_usuario_fk FOREIGN KEY (tenant_id, usuario_id)
        REFERENCES lacteos.usuario (tenant_id, id),
    CONSTRAINT dispositivo_identificador_unico UNIQUE (tenant_id, usuario_id, identificador),
    CONSTRAINT dispositivo_tenant_id_unico UNIQUE (tenant_id, id)
);
CREATE INDEX dispositivo_tenant_idx ON lacteos.dispositivo (tenant_id);

CREATE TABLE lacteos.sesion (
    id              uuid PRIMARY KEY,
    tenant_id       uuid        NOT NULL,
    usuario_id      uuid        NOT NULL,
    dispositivo_id  uuid,
    familia_id      uuid        NOT NULL,
    tipo_cliente    varchar(10) NOT NULL CHECK (tipo_cliente IN ('movil', 'web')),
    -- SHA-256 del refresh token. El token en claro nunca se guarda.
    token_hash      bytea       NOT NULL CHECK (octet_length(token_hash) = 32),
    creado_en       timestamptz NOT NULL DEFAULT now(),
    expira_en       timestamptz NOT NULL,
    usado_en        timestamptz,
    revocado_en     timestamptz,
    CONSTRAINT sesion_token_unico UNIQUE (token_hash),
    CONSTRAINT sesion_usuario_fk FOREIGN KEY (tenant_id, usuario_id)
        REFERENCES lacteos.usuario (tenant_id, id),
    CONSTRAINT sesion_dispositivo_fk FOREIGN KEY (tenant_id, dispositivo_id)
        REFERENCES lacteos.dispositivo (tenant_id, id),
    CONSTRAINT sesion_movil_con_dispositivo
        CHECK ((tipo_cliente = 'movil') = (dispositivo_id IS NOT NULL))
);
CREATE INDEX sesion_familia_idx ON lacteos.sesion (tenant_id, familia_id);
CREATE INDEX sesion_dispositivo_idx ON lacteos.sesion (tenant_id, dispositivo_id);

-- -----------------------------------------------------------------------------
-- Row-Level Security: habilitado y FORZADO (aplica incluso al dueño de la tabla).
-- -----------------------------------------------------------------------------
ALTER TABLE lacteos.tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE lacteos.tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_aislamiento ON lacteos.tenant
    USING (id = lacteos.tenant_actual())
    WITH CHECK (id = lacteos.tenant_actual());

ALTER TABLE lacteos.usuario ENABLE ROW LEVEL SECURITY;
ALTER TABLE lacteos.usuario FORCE ROW LEVEL SECURITY;
CREATE POLICY usuario_aislamiento ON lacteos.usuario
    USING (tenant_id = lacteos.tenant_actual())
    WITH CHECK (tenant_id = lacteos.tenant_actual());

ALTER TABLE lacteos.dispositivo ENABLE ROW LEVEL SECURITY;
ALTER TABLE lacteos.dispositivo FORCE ROW LEVEL SECURITY;
CREATE POLICY dispositivo_aislamiento ON lacteos.dispositivo
    USING (tenant_id = lacteos.tenant_actual())
    WITH CHECK (tenant_id = lacteos.tenant_actual());

ALTER TABLE lacteos.sesion ENABLE ROW LEVEL SECURITY;
ALTER TABLE lacteos.sesion FORCE ROW LEVEL SECURITY;
CREATE POLICY sesion_aislamiento ON lacteos.sesion
    USING (tenant_id = lacteos.tenant_actual())
    WITH CHECK (tenant_id = lacteos.tenant_actual());

-- Permisos mínimos para la API (sin DELETE en ninguna tabla).
GRANT SELECT, INSERT, UPDATE ON lacteos.tenant, lacteos.usuario, lacteos.dispositivo,
    lacteos.sesion TO lacteos_app;

-- -----------------------------------------------------------------------------
-- Búsquedas previas al tenant. Antes de iniciar sesión no se conoce el tenant, así que
-- estas funciones (dueño: lacteos_auth_lookup, con BYPASSRLS) devuelven solo los
-- identificadores necesarios para abrir después una transacción con app.tenant_id.
-- -----------------------------------------------------------------------------
GRANT SELECT (id, tenant_id, email) ON lacteos.usuario TO lacteos_auth_lookup;
GRANT SELECT (tenant_id, token_hash) ON lacteos.sesion TO lacteos_auth_lookup;

CREATE FUNCTION lacteos.auth_usuario_por_email(p_email text)
    RETURNS TABLE (tenant_id uuid, usuario_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
AS $$
    SELECT u.tenant_id, u.id FROM lacteos.usuario u WHERE u.email = lower(p_email)
$$;

CREATE FUNCTION lacteos.auth_tenant_por_refresh(p_hash bytea)
    RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
AS $$
    SELECT s.tenant_id FROM lacteos.sesion s WHERE s.token_hash = p_hash
$$;

-- El nuevo dueño necesita CREATE en el esquema solo durante el cambio de dueño.
GRANT CREATE ON SCHEMA lacteos TO lacteos_auth_lookup;
ALTER FUNCTION lacteos.auth_usuario_por_email(text) OWNER TO lacteos_auth_lookup;
ALTER FUNCTION lacteos.auth_tenant_por_refresh(bytea) OWNER TO lacteos_auth_lookup;
REVOKE CREATE ON SCHEMA lacteos FROM lacteos_auth_lookup;
REVOKE ALL ON FUNCTION lacteos.auth_usuario_por_email(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION lacteos.auth_tenant_por_refresh(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lacteos.auth_usuario_por_email(text) TO lacteos_app;
GRANT EXECUTE ON FUNCTION lacteos.auth_tenant_por_refresh(bytea) TO lacteos_app;
