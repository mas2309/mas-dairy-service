-- Crea la base de datos del servicio (ejecutar con un superusuario, después de bootstrap.sql).
-- Uso: psql -v base=lacteos -f db/crear-base.sql
CREATE DATABASE :"base" OWNER lacteos_migrador ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE :"base" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"base" TO lacteos_app;
