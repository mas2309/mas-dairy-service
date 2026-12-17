-- =============================================================================
-- Auditoría solo de inserción, con hash encadenado por tenant.
--
-- hash = sha256(hash_anterior || '|' || contenido canónico del evento)
-- Alterar o borrar un evento rompe la cadena desde ese punto (detectable).
-- =============================================================================
CREATE TABLE lacteos.auditoria (
    id              uuid PRIMARY KEY,
    secuencia       bigint      GENERATED ALWAYS AS IDENTITY,
    tenant_id       uuid        NOT NULL REFERENCES lacteos.tenant (id),
    ocurrido_en     timestamptz NOT NULL,
    actor_id        uuid,
    accion          varchar(60) NOT NULL,
    entidad         varchar(60) NOT NULL,
    entidad_id      uuid,
    detalle         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    hash_anterior   bytea,
    hash            bytea       NOT NULL,
    CONSTRAINT auditoria_secuencia_unica UNIQUE (secuencia)
);
CREATE INDEX auditoria_tenant_idx ON lacteos.auditoria (tenant_id, secuencia);

ALTER TABLE lacteos.auditoria ENABLE ROW LEVEL SECURITY;
ALTER TABLE lacteos.auditoria FORCE ROW LEVEL SECURITY;
CREATE POLICY auditoria_aislamiento ON lacteos.auditoria
    USING (tenant_id = lacteos.tenant_actual())
    WITH CHECK (tenant_id = lacteos.tenant_actual());

-- La API solo puede insertar y leer. Nunca UPDATE ni DELETE.
GRANT SELECT, INSERT ON lacteos.auditoria TO lacteos_app;

CREATE FUNCTION lacteos.auditoria_encadenar() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
AS $$
DECLARE
    v_anterior bytea;
BEGIN
    -- Serializa las inserciones del mismo tenant para que la cadena sea lineal.
    PERFORM pg_advisory_xact_lock(hashtextextended('auditoria:' || NEW.tenant_id::text, 0));

    SELECT a.hash INTO v_anterior
      FROM lacteos.auditoria a
     WHERE a.tenant_id = NEW.tenant_id
     ORDER BY a.secuencia DESC
     LIMIT 1;

    NEW.hash_anterior := v_anterior;
    NEW.hash := sha256(convert_to(
        coalesce(encode(v_anterior, 'hex'), '') || '|' ||
        NEW.id::text || '|' ||
        NEW.tenant_id::text || '|' ||
        to_char(NEW.ocurrido_en AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
        coalesce(NEW.actor_id::text, '') || '|' ||
        NEW.accion || '|' ||
        NEW.entidad || '|' ||
        coalesce(NEW.entidad_id::text, '') || '|' ||
        NEW.detalle::text,
        'UTF8'));
    RETURN NEW;
END
$$;

CREATE TRIGGER auditoria_encadenar
    BEFORE INSERT ON lacteos.auditoria
    FOR EACH ROW EXECUTE FUNCTION lacteos.auditoria_encadenar();

-- Defensa adicional: ni siquiera el dueño puede modificar o borrar eventos.
CREATE FUNCTION lacteos.auditoria_inmutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'la auditoría es solo de inserción' USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER auditoria_sin_update_delete
    BEFORE UPDATE OR DELETE ON lacteos.auditoria
    FOR EACH ROW EXECUTE FUNCTION lacteos.auditoria_inmutable();
CREATE TRIGGER auditoria_sin_truncate
    BEFORE TRUNCATE ON lacteos.auditoria
    FOR EACH STATEMENT EXECUTE FUNCTION lacteos.auditoria_inmutable();
