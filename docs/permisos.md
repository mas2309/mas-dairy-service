# Matriz de permisos por rol

Fuente de verdad en código: `Rol::tiene` en `crates/identidad/domain/src/rol.rs`
(probada en `matriz_de_permisos`). Si cambia una, cambie la otra.

| Permiso                 | superadmin | admin_cliente | operador | recolector |
|-------------------------|:----------:|:-------------:|:--------:|:----------:|
| Crear cliente           | ✅         | ❌            | ❌       | ❌         |
| Crear usuario           | ❌         | ✅ (1)        | ❌       | ❌         |
| Ver usuarios            | ✅ (2)     | ✅            | ✅       | ❌         |
| Gestionar dispositivos  | ❌         | ✅            | ❌       | ❌         |

1. Solo dentro de su propio cliente y solo con rol `operador` o `recolector`.
2. Todos los permisos actúan dentro del tenant del token. El superadmin pertenece al
   cliente "plataforma", así que solo ve los usuarios de la plataforma.

Reglas transversales:

- El tenant sale SIEMPRE del token de acceso (`ContextoAuth`). Ningún DTO acepta
  `tenant_id` (`deny_unknown_fields` lo rechaza).
- Un recurso de otro cliente responde 404, igual que uno inexistente.
- Por defecto se niega: un permiso nuevo no lo tiene ningún rol hasta agregarlo aquí.
