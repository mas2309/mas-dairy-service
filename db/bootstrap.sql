-- =============================================================================
-- Bootstrap de roles de PostgreSQL para mas-dairy-service.
--
-- Se ejecuta UNA vez por servidor, con un superusuario, antes de las migraciones.
-- Es idempotente: se puede volver a correr sin efectos.
--
-- Roles:
--   lacteos_migrador     Dueño del esquema y de las tablas. Solo lo usan las migraciones.
--   lacteos_app          Rol con el que se conecta la API. NO es dueño de las tablas,
--                        NO tiene BYPASSRLS ni es superusuario: siempre lo filtra RLS.
--   lacteos_auth_lookup  Sin login. Solo es dueño de las funciones SECURITY DEFINER que
--                        resuelven el tenant de un correo o de un refresh token antes
--                        de iniciar sesión (cuando aún no se conoce el tenant).
--
-- Las contraseñas NO van aquí. Asígnelas después, por ejemplo con psql:
--   \password lacteos_migrador
--   \password lacteos_app
-- =============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lacteos_migrador') THEN
        CREATE ROLE lacteos_migrador LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lacteos_app') THEN
        CREATE ROLE lacteos_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
            CONNECTION LIMIT 100;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lacteos_auth_lookup') THEN
        CREATE ROLE lacteos_auth_lookup NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
    END IF;
END
$$;

-- Garantiza los atributos aunque los roles ya existieran con otros.
ALTER ROLE lacteos_app NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
ALTER ROLE lacteos_migrador NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;

-- El migrador necesita poder asignar a lacteos_auth_lookup como dueño de sus funciones.
GRANT lacteos_auth_lookup TO lacteos_migrador;
