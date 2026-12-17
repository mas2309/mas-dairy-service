-- Esquema propio del servicio. Lo crea y lo posee lacteos_migrador.
CREATE SCHEMA IF NOT EXISTS lacteos;
REVOKE ALL ON SCHEMA lacteos FROM PUBLIC;
GRANT USAGE ON SCHEMA lacteos TO lacteos_app, lacteos_auth_lookup;

-- El esquema public no se usa: nadie distinto del dueño puede crear objetos allí.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Tenant de la transacción actual. Cada transacción de la API hace
--   SELECT set_config('app.tenant_id', '<uuid>', true)
-- (equivalente a SET LOCAL). Si no se fijó, devuelve NULL y las políticas RLS no dejan
-- ver ni escribir ninguna fila.
CREATE FUNCTION lacteos.tenant_actual() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    SET search_path = pg_catalog
AS $$
    SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid
$$;
REVOKE ALL ON FUNCTION lacteos.tenant_actual() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lacteos.tenant_actual() TO lacteos_app, lacteos_auth_lookup;
