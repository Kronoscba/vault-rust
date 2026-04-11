# Feature: GhostSync Protocol - Sincronización y Autenticación

## Context & Purpose

Definir cómo el cliente y el servidor sincronizan las contraseñas del usuario
sin que el servidor pueda leer nada, y cómo el usuario se autentica sin enviar
su master password.

## Business Rules

1. El servidor NUNCA recibe la master password del usuario
2. El servidor NO puede descifrar las contraseñas guardadas
3. El usuario puede tener múltiples dispositivos sincronizados (PC, notebook,
   celular)
4. Los conflictos de edición se resuelven sin pérdida de datos
5. La autenticación usa OPAQUE (PAKE)

## Acceptance Criteria

- [ ] Especificado el registro de usuario con OPAQUE
- [ ] Especificado el login con OPAQUE
- [ ] Especificada la sincronización con Merkle Tree
- [ ] Especificada la resolución de conflictos
- [ ] Documentado el formato de los datos sincronizados

## 1. Autenticación - OPAQUE

### Qué es OPAQUE

OPAQUE es un PAKE (Password-Authenticated Key Exchange). Permite que el servidor
valide al usuario sin conocer su password ni su hash.

### Beneficios

- El servidor nunca ve la password
- El servidor nunca ve un hash de la password
- Resistente a ataques de fuerza bruta offline incluso si el servidor es
  hackeado

### Registro de usuario (primera vez)

**Flujo:**

| Cliente                                              | Servidor                               |
| ---------------------------------------------------- | -------------------------------------- |
| 1. usuario escribe su password                       |                                        |
| 2. genera salt (16 bytes aleatorios)                 |                                        |
| 3. master_key = Argon2id(password, salt)             |                                        |
| 4. opake_key = HKDF(master_key, "vault-rust:opaque") |                                        |
| 5. registration_request = OPAQUE_register(opake_key) |                                        |
| 6. envía registration_request + salt                 | -------->                              |
|                                                      | 7. guarda salt + registration_response |
| 8. recibe registration_response                      | <--------                              |
| 9. guarda localmente                                 |                                        |

### Lo que almacena el servidor

- `user_id` (identificador único)
- `salt` (público, no es secreto)
- `opaque_envelope` (datos cifrados de OPAQUE)

**El servidor NO almacena:**

- La password
- Ningún hash de la password
- Ninguna clave que pueda descifrar el vault

### Lo que almacena el cliente localmente

- `salt` (para futuras derivaciones)
- `master_key` solo en RAM (se borra al cerrar la sesión)

### Login de usuario (entrada al vault)

**Flujo:**

| Cliente                                              | Servidor                         |
| ---------------------------------------------------- | -------------------------------- |
| 1. usuario escribe su password                       |                                  |
| 2. pide el salt del usuario                          | -------->                        |
|                                                      | 3. responde con el salt guardado |
| 4. recibe salt                                       | <--------                        |
| 5. master_key = Argon2id(password, salt)             |                                  |
| 6. opake_key = HKDF(master_key, "vault-rust:opaque") |                                  |
| 7. login_request = OPAQUE_login(opake_key)           |                                  |
| 8. envía login_request                               | -------->                        |
|                                                      | 9. valida login_request          |
|                                                      | 10. genera session_token         |
| 11. recibe session_token                             | <--------                        |
| 12. guarda session_token (solo en RAM)               |                                  |

### Session Token

| Propiedad                | Valor                                       |
| ------------------------ | ------------------------------------------- |
| Duración por defecto     | 1 hora                                      |
| Configurable por usuario | 15min - 24h                                 |
| Dónde se guarda          | Solo en RAM (nunca en disco)                |
| Para qué sirve           | Autenticar operaciones de sincronización    |
| Cómo se revoca           | Logout manual, timeout, o revocación remota |

### Cierre de sesión

El usuario puede:

- Cerrar sesión manualmente (revoca token inmediatamente)
- Dejar que expire por tiempo
- Revocar TODAS las sesiones remotas (si perdió un dispositivo)

## 2. Sincronización - Merkle Tree

### Por qué Merkle Tree y no CRDTs

- CRDTs son más complejos de implementar correctamente
- Merkle Tree es suficiente para un vault de contraseñas (pocas ediciones
  simultáneas)
- Más fácil de auditar y testear
- Más fácil de depurar cuando algo anda mal

### Estructura del Merkle Tree

Cada ítem del vault (una contraseña) es una **hoja** del árbol.

**Hoja (un ítem del vault):** ítem = { id: UUID, sitio: "https://gmail.com",
username: "usuario@email.com", password: "cifrada_con_AES_GCM", notas:
"cifrado", creado: timestamp, modificado: timestamp }

hash_de_hoja = SHA256( id + version + modificado + password_cifrada )

**Nodo interno (agrupa varias hojas):** hash_de_nodo = SHA256(
hash_hijo_izquierdo + hash_hijo_derecho + timestamp )

**Raíz del árbol:** root_hash = SHA256( ... ) ← Este hash identifica TODO el
vault

### Visualización simple

┌─────────────┐ │ root_hash │ └──────┬──────┘ │ ┌────────────┴────────────┐ │ │
┌────┴────┐ ┌────┴────┐ │ nodo A │ │ nodo B │ └────┬────┘ └────┬────┘ │ │
┌───────┴───────┐ ┌──────┴──────┐ │ │ │ │ ┌──┴──┐ ┌──┴──┐ ┌──┴──┐ ┌──┴──┐
│item1│ │item2│ │item3│ │item4│ │gmail│ │twitter│ │instagram│ │banco│ └─────┘
└─────┘ └─────┘ └─────┘

### Datos que se sincronizan (importante)

| Tipo de dato               | ¿Cifrado?           | ¿Quién lo ve?                            |
| -------------------------- | ------------------- | ---------------------------------------- |
| Contraseña, usuario, URL   | ✅ SÍ (AES-256-GCM) | Solo el cliente                          |
| IDs de los ítems           | ❌ NO               | El servidor (necesario para sincronizar) |
| Timestamps de modificación | ❌ NO               | El servidor                              |
| Hashes del árbol           | ❌ NO               | El servidor                              |

**El servidor puede ver QUÉ cambió, pero no QUÉ contiene.**

**Hoja (un ítem del vault):**

ítem = { id: UUID, sitio: "https://gmail.com", username: "usuario@email.com",
password: "cifrada_con_AES_GCM", notas: "cifrado", creado: timestamp,
modificado: timestamp }

hash_de_hoja = SHA256( id + version + modificado + password_cifrada )

### Flujo de sincronización

#### Pull (cliente obtiene cambios del servidor)

El cliente le pregunta al servidor: "¿qué cambió desde la última vez?"

| Cliente                                      | Servidor                              |
| -------------------------------------------- | ------------------------------------- |
| 1. envía su último root_hash conocido        | -------->                             |
|                                              | 2. compara con su root_hash actual    |
|                                              | 3. si son iguales → sin cambios       |
|                                              | 4. si diferentes → calcula qué cambió |
| 5. recibe lista de nodos modificados         | <--------                             |
| 6. descarga los ítems cifrados que le faltan |                                       |
| 7. actualiza su Merkle Tree local            |                                       |
| 8. revisa si hay conflictos                  |                                       |

#### Push (cliente envía cambios al servidor)

El cliente le dice al servidor: "acá están mis cambios"

| Cliente                                         | Servidor                                    |
| ----------------------------------------------- | ------------------------------------------- |
| 1. calcula los nuevos hashes locales            |                                             |
| 2. envía los nodos modificados + ítems cifrados | -------->                                   |
|                                                 | 3. valida que los datos estén bien formados |
|                                                 | 4. aplica los cambios (si no hay conflicto) |
|                                                 | 5. actualiza su Merkle Tree                 |
| 6. recibe confirmación                          | <--------                                   |

#### Sincronización automática

El cliente sincroniza automáticamente cuando:

- Al iniciar sesión
- Cada 5 minutos (si hay cambios pendientes)
- Antes de cerrar sesión
- Cuando el usuario pide "sincronizar ahora" manualmente

## 3. Resolución de conflictos

### ¿Qué es un conflicto?

Dos dispositivos modifican la misma contraseña al mismo tiempo, sin conocer los
cambios del otro.

### Ejemplo de conflicto

| Dispositivo A                              | Dispositivo B                              |
| ------------------------------------------ | ------------------------------------------ |
| Modificó password de gmail.com a las 10:00 | Modificó password de gmail.com a las 10:05 |
| No sabe que B también modificó             | No sabe que A también modificó             |

Cuando ambos sincronizan, hay un CONFLICTO.

### Estrategia: Last Write Wins (LWW) + Historial

**Regla automática:**

- Se comparan los timestamps de modificación
- El cambio más RECIENTE gana
- El cambio más VIEJO se guarda en historial (no se pierde)

**Resultado del ejemplo:**

Gana: Dispositivo B (timestamp 10:05) Perdió: Dispositivo A (timestamp 10:00) El
usuario A recibe notificación: "Tu cambio fue sobrescrito"

### Resolución manual (opcional)

Si el usuario prefiere decidir:

- El cliente muestra ambos valores enfrentados
- Usuario elige cuál prefiere
- Opción de hacer merge manual (ej: combinar notas)

### Historial de versiones

- Se guardan las últimas 10 versiones de cada ítem
- El usuario puede revertir a cualquier versión anterior
- El historial también se sincroniza entre dispositivos

### Notificación al usuario

Cuando ocurre un conflicto automático: 📢 AVISO: La contraseña de "gmail.com"
fue modificada desde otro dispositivo. Versión actual: (la que ves) Versión
sobrescrita: (la del otro dispositivo) [Ver historial] [Ignorar]

## 4. Formato de los datos sincronizados

### Envío al servidor (push)

El cliente envía esto cuando tiene cambios:

```json
{
    "user_id": "uuid-del-usuario",
    "session_token": "token-de-sesion",
    "changes": [
        {
            "type": "update",
            "item_id": "uuid-del-item",
            "version": 5,
            "timestamp": 1700000000,
            "ciphertext": "base64...",
            "parent_hash": "hash-del-nodo-padre"
        }
    ],
    "new_root_hash": "nuevo-hash-raiz"
}
```

Respuesta del servidor (pull)

El servidor responde con los cambios que el cliente no tiene:

````{
    "status": "ok",
    "conflicts": [
        {
            "item_id": "uuid-del-item",
            "server_version": 6,
            "client_version": 5,
            "ciphertext": "base64..."
        }
    ],
    "new_root_hash": "hash-raiz-del-servidor"
}```

Ítem cifrado (formato completo en disco)
Cada contraseña guardada tiene este formato:

+---------+----------+------------------+----------+
| version | nonce    | ciphertext       | tag      |
| 1 byte  | 12 bytes | texto cifrado    | 16 bytes |
+---------+----------+------------------+----------+

version: 0x01 = AES-256-GCM

nonce: 8 bytes timestamp + 4 bytes contador

ciphertext: el JSON del ítem cifrado

tag: autenticación (evita manipulaciones)

Tamaños aproximados                    Tipo de dato	Tamaño
Ítem con una contraseña (cifrado)		~500 bytes
Solicitud push (10 cambios)				~5 KB
Respuesta pull (100 cambios)			~50 KB
Merkle Tree completo (1000 ítems)		~1 MB

## 5. Seguridad del protocolo

### ¿Qué protecciones tiene?

| Ataque | ¿Cómo lo evitamos? |
|--------|---------------------|
| Servidor malicioso modifica datos | Cada ítem tiene tag de autenticación. El cliente valida antes de usar. |
| Replay attack (repetir una petición vieja) | Timestamps + versión incremental. Las peticiones viejas se rechazan. |
| Man-in-the-middle | Todo va por TLS. Además OPAQUE protege la autenticación. |
| Servidor intenta leer contraseñas | Están cifradas con AES-256-GCM. El servidor no tiene la clave. |
| Servidor ve metadatos | Metadatos mínimos (IDs, timestamps, hashes). No ve URLs ni passwords. |

### Metadatos que el servidor SÍ ve

El servidor necesita esto para funcionar:
- Qué ítems existen (sus IDs)
- Cuándo se modificó cada ítem (timestamp)
- La estructura del árbol (hashes)

### Metadatos que el servidor NO ve

El servidor nunca puede ver:
- Las URLs de los sitios
- Los nombres de usuario
- Las contraseñas
- Las notas privadas

### Si el servidor es hackeado

**El atacante obtiene:**
- IDs de ítems
- Fechas de modificación
- Hashes (que no sirven sin los datos originales)

**El atacante NO obtiene:**
- Ninguna contraseña
- Ningún nombre de usuario
- La master password del usuario

### Si roban la laptop del usuario (apagada)

**El atacante obtiene:**
- El archivo del vault (cifrado)

**El atacante NO obtiene:**
- Las contraseñas (necesita la master password para descifrar)
- El servidor no está comprometido

## 6. Definición de términos

| Término | Qué significa |
|---------|----------------|
| OPAQUE | Protocolo que permite autenticarte sin enviar tu password al servidor |
| PAKE | Password-Authenticated Key Exchange (el tipo de protocolo que usa OPAQUE) |
| Merkle Tree | Estructura de datos en forma de árbol que permite detectar cambios fácilmente |
| Root hash | Un hash único que representa TODO el vault. Si cambia algo, cambia el root hash |
| Delta sync | Sincronizar solo los cambios, no todo el vault completo |
| LWW | Last Write Wins - la última modificación es la que queda |
| Session token | Un código temporal que demuestra que estás autenticado |

## Resumen del protocolo

**Autenticación (OPAQUE):**
1. El usuario escribe su master password
2. El cliente deriva claves localmente
3. El servidor valida sin ver la password
4. Se obtiene un session token

**Sincronización (Merkle Tree):**
1. El cliente y servidor comparan sus root hashes
2. Si son diferentes, se intercambian solo los nodos cambiados
3. Los datos sensibles viajan cifrados
4. Los conflictos se resuelven con Last Write Wins

**Seguridad:**
- El servidor nunca ve passwords ni datos descifrados
- Todo el tráfico va por TLS
- Las claves se limpian de la RAM al cerrar

## Lo que el usuario experimenta

1. Crea cuenta (elige master password)
2. Agrega sus contraseñas
3. Instala vault-rust en otro dispositivo
4. Inicia sesión con la misma master password
5. ¡Las contraseñas aparecen automáticamente!
6. Modifica en un dispositivo → aparece en el otro

## Definition of Done

- [ ] OPAQUE especificado (registro y login)
- [ ] Merkle Tree especificado
- [ ] Resolución de conflictos documentada
- [ ] Formato de datos definido
- [ ] Seguridad del protocolo documentada
- [ ] Términos claramente definidos
````
